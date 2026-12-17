#!/usr/bin/env python3
"""Rootless project environments for an unmodified OpenCode installation."""

from __future__ import annotations

import argparse
import contextlib
from contextvars import ContextVar
import csv
import errno
import fcntl
import glob
import gzip
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import posixpath
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unicodedata
import urllib.error
import urllib.request
import uuid

_SUBPROCESS_POPEN = subprocess.Popen

# Older auto-updaters can exec this flat script directly, without the
# installed wrapper's -B. Keep a pinned install immutable in both cases.
if not __package__ and __name__ == "__main__":
    sys.dont_write_bytecode = True

if __package__:
    from . import (
        cli_help,
        credentials,
        dependencies,
        history_reader,
        history_recovery,
        lifecycle_output,
        log_config,
        native_tabs,
        opencode_compat,
        opencode_v2_io,
        paths,
        plugin_compat,
        private_memory,
        runtime_safeguard,
        runtime_slot,
        startup_output,
        sync_config,
        vault,
        web_studio_compat,
        workspace_control,
        workspace_identity,
        workspace_reset,
        workspace_service,
    )
else:
    import cli_help
    import credentials
    import dependencies
    import history_reader
    import history_recovery
    import lifecycle_output
    import log_config
    import native_tabs
    import opencode_compat
    import opencode_v2_io
    import paths
    import plugin_compat
    import private_memory
    import runtime_safeguard
    import runtime_slot
    import startup_output
    import sync_config
    import vault
    import web_studio_compat
    import workspace_control
    import workspace_identity
    import workspace_reset
    import workspace_service

PACKAGE = Path(__file__).resolve().parent
APP = paths.source_root(PACKAGE)
_DEFAULT_WAIT_HISTORY = workspace_service.wait_history
_DEFAULT_CANCEL_BACKGROUND_JOBS = workspace_service.cancel_background_jobs_on_exit
LABEL = "io.oc-box.workspace"
MARKER = ".oc-box-id"
CONTAINER_OPENCODE = "/opt/oc-box/runtime/bin/opencode"
DISTROS = {
    "tumbleweed": (
        "registry.opensuse.org/opensuse/tumbleweed:latest",
        dependencies.baseline_install("tumbleweed"),
    ),
    "leap": (
        "registry.opensuse.org/opensuse/leap:latest",
        dependencies.baseline_install("leap"),
    ),
    "ubuntu": (
        "docker.io/library/ubuntu:24.04",
        dependencies.baseline_install("ubuntu"),
    ),
    "debian": (
        "docker.io/library/debian:stable",
        dependencies.baseline_install("debian"),
    ),
    "fedora": (
        "registry.fedoraproject.org/fedora:latest",
        dependencies.baseline_install("fedora"),
    ),
    "arch": (
        "docker.io/library/archlinux:base",
        dependencies.baseline_install("arch"),
    ),
    "alpine": (
        "docker.io/library/alpine:latest",
        dependencies.baseline_install("alpine"),
    ),
}
ALIASES = {
    "opensuse": "tumbleweed",
    "opensuse-tumbleweed": "tumbleweed",
    "opensuse-leap": "leap",
    "archlinux": "arch",
}


class BoxError(Exception):
    pass


class HostImportUnavailable(BoxError):
    """Fixed preflight guidance from the host terminal or clipboard helper."""


class HistoryPending(BoxError):
    """A session's history is not settled right now; others may still sync."""


class HistoryWaitTimeout(BoxError):
    """Keep the fixed refusal separate from aggregate readiness diagnostics."""

    def __init__(
        self,
        diagnostic,
        *,
        recovery_eligible=False,
        recovery_reason="readiness-unverified",
        timing_diagnostic=None,
        interrupted_foreground=False,
    ):
        super().__init__("OpenCode 2.x history wait failed (activity-timeout).")
        self.diagnostic = diagnostic
        self.recovery_eligible = recovery_eligible
        self.recovery_reason = recovery_reason
        self.timing_diagnostic = timing_diagnostic
        self.interrupted_foreground = interrupted_foreground


_TTY_PROGRESS = ContextVar("oc_box_tty_progress", default=())
_QUIET_SYNC_BINDING = ContextVar("oc_box_quiet_sync_binding", default=None)
_QUIT_EXPORT_CONNECTION = ContextVar("oc_box_quit_export_connection", default=None)
_QUIT_FORCE_FULL_SESSIONS = ContextVar("oc_box_quit_force_full_sessions", default=None)
_QUIT_FORCE_REIMPORT_SESSIONS = ContextVar(
    "oc_box_quit_force_reimport_sessions", default=None
)
_QUIT_FORCE_ALL = object()
_LIVE_EXPORT_WORKER = ContextVar("oc_box_live_export_worker", default=None)
_GUARDED_PURGE_HISTORY = ContextVar("oc_box_guarded_purge_history", default=None)
_STANDALONE_RUNTIME_DIGEST = ContextVar(
    "oc_box_standalone_runtime_digest", default=None
)
_STANDALONE_RUNTIME_CONTAINER = ContextVar(
    "oc_box_standalone_runtime_container", default=None
)
_EXEC_WORKDIR = ContextVar("oc_box_exec_workdir", default=None)
_RESET_CONTAINER = ContextVar("oc_box_reset_container", default=(None, None))


@contextlib.contextmanager
def _exec_workdir(path):
    token = _EXEC_WORKDIR.set(path)
    try:
        yield
    finally:
        _EXEC_WORKDIR.reset(token)


_RESET_CONTAINER_MISSING = (
    "The existing workspace container is missing. To rebuild it explicitly, "
    "use 'oc-box reset --recreate'."
)


class _QuietSyncBinding:
    """Pass-local engine identity, also usable by flat launcher imports."""

    __slots__ = (
        "container",
        "mounts",
        "engine_env",
        "start_requested",
        "start_verified",
    )

    def __init__(self, container, mounts, engine_env):
        self.container = container
        self.mounts = mounts
        self.engine_env = engine_env
        self.start_requested = False
        self.start_verified = False


_DEBUG_ONLY_STAGES = frozenset(
    {"history-wait", "history-sync", "history-recovery", "shutdown"}
)


@contextlib.contextmanager
def loading_stage(label, *, stage=None, interval=0.1, stream=None):
    """Foreground CLI feedback; Python stream proxying must nest lexically.

    Only explicitly tagged stages opt in to concise presentation and journaling.
    The label is for display, never diagnostic metadata.
    """
    started = time.monotonic()
    outcome = "failure"
    try:
        with _loading_progress(
            label,
            started,
            interval,
            stream,
            stage is not None and lifecycle_output.concise(),
        ):
            yield
        outcome = "success"
    except KeyboardInterrupt:
        outcome = "cancelled"
        raise
    finally:
        if stage is not None:
            startup_failed = outcome == "failure" and stage not in _DEBUG_ONLY_STAGES
            lifecycle_output.record(
                "lifecycle.stage",
                level="error" if startup_failed else "debug",
                stage=stage,
                reason="startup-failed" if startup_failed else None,
                outcome=outcome,
                duration_ms=int((time.monotonic() - started) * 1000),
            )


@contextlib.contextmanager
def _loading_progress(label, started, interval, stream, concise):
    stream = sys.stderr if stream is None else stream
    try:
        fd = stream.fileno()
        interactive = (
            stream.isatty()
            and os.environ.get("TERM") != "dumb"
            and os.get_terminal_size(fd).columns > 1
        )
    except (AttributeError, OSError, ValueError):
        interactive = False
    if concise and not interactive:
        yield
        return
    progress = _TTY_PROGRESS.get()
    if concise and progress:
        coalesces, matches, show_stage, _ = progress[-1]
        if coalesces and matches(stream):
            with show_stage(label, started):
                yield
            return

    badge = startup_output.badge_for(stream, temporary=True) if interactive else None
    final_badge = startup_output.badge_for(stream) if interactive else None
    stopped = threading.Event()
    lock = threading.RLock()
    drawn = False
    badge_erase = ""
    partial_output = False
    retired = False
    writable = True
    worker = None
    frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    try:
        frames.encode(getattr(stream, "encoding", None) or "ascii")
    except (LookupError, UnicodeError):
        frames = "|/-\\"
    frame = 0

    def emit(text):
        nonlocal writable
        if writable:
            try:
                stream.write(text)
                stream.flush()
            except (OSError, ValueError):
                # Progress is best-effort; do not replace the operation's error.
                writable = False

    def clear():
        nonlocal drawn, badge_erase
        if drawn:
            emit(badge_erase + "\r\x1b[K")
            drawn = False
            badge_erase = ""

    def clip(text, width):
        result = []
        for character in text:
            cells = (
                0
                if unicodedata.combining(character)
                else 2
                if unicodedata.east_asian_width(character) in ("W", "F")
                else 1
            )
            if cells > width:
                break
            result.append(character)
            width -= cells
        return "".join(result)

    def render(suffix, *, final=False):
        nonlocal drawn, frame, badge_erase
        try:
            # Query the actual output fd on every draw, including after resize;
            # leave the last cell unused to avoid terminal autowrap.
            width = max(os.get_terminal_size(fd).columns - 1, 0)
        except (OSError, ValueError):
            width = 0
        mark = (
            startup_output.Badge()
            if retired
            else (final_badge if final else badge).fit(width + 1)
        )
        width -= mark.cells
        spinner = "" if final else frames[frame % len(frames)] + " "
        frame += 1
        prefix = "".join(
            character if character.isprintable() else " "
            for character in f"oc-box: {spinner}{label}"
        )
        text = (
            clip(prefix, width - len(suffix)) + suffix
            if len(suffix) < width
            else suffix.lstrip()[:width]
        )
        output = (
            text + "\n"
            if retired
            else badge_erase + "\r\x1b[K" + mark.wire + text + ("\n" if final else "")
        )
        # A flush can be interrupted after the terminal already got the badge.
        # Keep its deletion armed before attempting the output.
        drawn = not final
        badge_erase = mark.erase
        emit(output)

    class StageOutput:
        """Separate Python output without saving it or capturing child fds."""

        def __init__(self, target):
            self.target = target

        def __getattr__(self, name):
            return getattr(self.target, name)

        def write(self, text):
            nonlocal partial_output
            with lock:
                if text:
                    clear()
                count = self.target.write(text)
                if text:
                    partial_output = not text.endswith("\n")
                return count

        def writelines(self, lines):
            for line in lines:
                self.write(line)

    def same_terminal(other):
        while isinstance(other, StageOutput):
            other = other.target
        if other is stream:
            return True
        try:
            here, there = os.fstat(fd), os.fstat(other.fileno())
            return other.isatty() and (here.st_dev, here.st_ino) == (
                there.st_dev,
                there.st_ino,
            )
        except (AttributeError, OSError, ValueError):
            return False

    def redraw():
        if not retired and not partial_output:
            render(f"... ({int(time.monotonic() - started)}s elapsed)")

    @contextlib.contextmanager
    def show_stage(message, since):
        nonlocal label, started
        previous = label, started
        try:
            with lock:
                label, started = message, since
                redraw()
            yield
        finally:
            with lock:
                try:
                    clear()
                finally:
                    label, started = previous

    def retire():
        nonlocal retired
        with lock:
            retired = True
            stopped.set()
            clear()

        def finish_live_row():
            with lock:
                # The child may have left a partial line. Start later launcher
                # output on a separate row without a carriage return or erase.
                emit("\n")

        return stream, same_terminal, finish_live_row

    def heartbeat():
        while not stopped.wait(interval):
            with lock:
                if not writable:
                    return
                redraw()

    with contextlib.ExitStack() as redirects:
        entered = False
        failed = True
        try:
            if interactive:
                # Python warnings/status lines must not be overwritten by a redraw.
                # Inherited subprocess fds and previously saved stream references
                # remain direct output; this is not a terminal recorder or relay.
                for name, redirect in (
                    ("stdout", contextlib.redirect_stdout),
                    ("stderr", contextlib.redirect_stderr),
                ):
                    target = getattr(sys, name)
                    if same_terminal(target):
                        redirects.enter_context(redirect(StageOutput(target)))
                token = _TTY_PROGRESS.set(
                    (*progress, (concise, same_terminal, show_stage, retire))
                )
                redirects.callback(_TTY_PROGRESS.reset, token)
                render("... (0s elapsed)")
                worker = threading.Thread(target=heartbeat, daemon=True)
                worker.start()
            else:
                emit(f"oc-box: {label}...\n")
            entered = True
            yield
            failed = False
        finally:
            stopped.set()
            try:
                if worker is not None:
                    # start() may be interrupted before the thread is joinable.
                    # The stop event also prevents a late starter from painting.
                    with contextlib.suppress(RuntimeError):
                        worker.join()
            finally:
                with lock:
                    if concise or not entered:
                        clear()
                    else:
                        elapsed = time.monotonic() - started
                        suffix = (
                            f" failed after {elapsed:.1f}s"
                            if failed
                            else f" done ({elapsed:.1f}s)"
                        )
                        if interactive:
                            if partial_output:
                                emit("\n")
                            render(suffix, final=True)
                        else:
                            emit(f"oc-box: {label}{suffix}\n")


@contextlib.contextmanager
def _startup_tool_output():
    """Keep live Podman/installer output on inherited FDs without a redraw."""
    terminals = []
    # Diagnostics permit independent nested stages. Retire every active
    # painter before handing over the terminal, not just the innermost one.
    for _, _, _, retire in reversed(_TTY_PROGRESS.get()):
        stream, matches, separate = retire()
        if not any(matches(other) for other, _ in terminals):
            terminals.append((stream, separate))
    try:
        yield
    finally:
        for _, separate in terminals:
            separate()


def run_tui(command, *, file_drops=None):
    # Lazy import also keeps noninteractive CLI/library consumers lightweight.
    if __package__:
        from .terminal_ui import run_tui as relay
    else:
        from terminal_ui import run_tui as relay

    preview_options = {}
    preview_open = getattr(command, "preview_host_open", None)
    if callable(preview_open):
        if __package__:
            from . import file_preview_host
        else:
            import file_preview_host
        preview_options = {
            "preview_relay": file_preview_host.Relay(),
            "preview_open": preview_open,
        }
    return relay(
        command,
        env=getattr(command, "environment", None),
        **getattr(command, "engine_spawn_options", {}),
        **({"file_drops": file_drops} if file_drops is not None else {}),
        **preview_options,
    )


def validate_host_drop(version=None):
    if __package__:
        from . import host_drop
    else:
        import host_drop
    try:
        return host_drop.preflight(version)
    except host_drop.DropError as error:
        raise HostImportUnavailable(str(error)) from None


def report_host_import_refusal(feature, error):
    reason = (
        str(error)
        if isinstance(error, HostImportUnavailable)
        else "Native OpenCode or terminal compatibility could not be verified."
    )
    startup_output.line(
        f"oc-box: {feature} is off for this client. {reason} "
        "The workspace preference is unchanged.",
        flush=True,
    )


def workspace_ui_preferences(path, data):
    if __package__:
        from . import workspace_preferences
    else:
        import workspace_preferences
    try:
        return workspace_preferences.read(path, data["id"])
    except workspace_preferences.PreferenceError as error:
        raise BoxError(str(error)) from None


def _startup_logo_choice(args):
    """Best-effort display lookup; never use it to authorize a launch."""
    if __package__:
        from . import workspace_preferences
    else:
        import workspace_preferences
    default = workspace_preferences.DEFAULT_STARTUP_LOGO
    try:
        path, data = find_workspace(args.project, args.workspace)
        if data is not None:
            return workspace_ui_preferences(path, data).get("startup_logo", default)
    except (BoxError, OSError, ValueError, KeyError, TypeError):
        # Leave the actual refusal and its ordering to the regular admission.
        return "ascii"
    return default


def configure_host_drop(path, data, args, version, *, saved=None, persist=True):
    """Resolve the separate host preference before unlock or lifecycle changes."""
    if getattr(args, "_host_drop_resolved", False):
        return
    if __package__:
        from . import workspace_preferences
    else:
        import workspace_preferences
    requested = getattr(args, "host_drop", None)
    if requested is not None and type(requested) is not bool:
        raise BoxError("Invalid host file-drop preference.")
    try:
        # Validate even when overriding: corrupt policy is not permission to
        # replace an unverified workspace's preference file.
        if saved is None:
            saved = workspace_ui_preferences(path, data)
        # A start/reset or attach never writes this independent host choice.
        args._saved_host_file_open = saved.get("host_file_open")
        wanted = saved["host_drop"] if requested is None else requested
        enabled = False
        if wanted:
            try:
                # Automatic noninteractive/unsupported terminals must not add
                # a version probe ahead of ordinary credential validation.
                if version is None:
                    validate_host_drop()
                    version = resolve_workspace_version(data, args)
                    args._opencode_release = version
                validate_host_drop(version)
                enabled = True
            except BoxError as error:
                if requested is True:
                    raise
                if sys.stdin.isatty() and sys.stdout.isatty():
                    report_host_import_refusal("Host file importing", error)
        if requested is not None and persist:
            workspace_preferences.set_host_drop(path, data["id"], requested)
            startup_output.line(
                "oc-box: Saved workspace host importing: "
                + ("enabled." if requested else "disabled.")
                + " Existing clients keep their current setting.",
                flush=True,
            )
    except workspace_preferences.PreferenceError as error:
        raise BoxError(str(error)) from None
    args._host_drop_wanted = wanted
    args._host_drop_enabled = enabled
    args._host_drop_resolved = True


def effective_host_drop(args):
    return bool(getattr(args, "_host_drop_enabled", getattr(args, "host_drop", False)))


def effective_host_file_open(args, data):
    """The owning launcher and attached native clients resolve this separately."""
    requested = getattr(args, "host_file_open", None)
    if requested is not None:
        return requested is True
    saved = getattr(args, "_saved_host_file_open", None)
    if saved is not None:
        return saved is True
    if "restored_from" in data:
        return False
    if __package__:
        from . import host_file_open_policy
    else:
        import host_file_open_policy
    return host_file_open_policy.enabled(
        PACKAGE, home=Path.home(), registry=state_root()
    )


def effective_image_preview(args):
    """Only a caller or a prevalidated owning-launch snapshot requests an override."""
    requested = getattr(args, "image_preview", None)
    if requested is not None:
        return requested is True
    return getattr(args, "_image_preview_enabled", False) is True


def effective_live_history_sync(args):
    """Return whether an owning V2 launch should run paced background history sync."""
    resolved = getattr(args, "_live_history_sync_enabled", None)
    if resolved is not None:
        return resolved is True
    requested = getattr(args, "live_history_sync", None)
    if requested is not None:
        return requested is True
    return True


def effective_live_history_sync_sidebar(args):
    """Return whether an owning V2 TUI should show live history sync status in the sidebar."""
    if not effective_live_history_sync(args):
        return False
    resolved = getattr(args, "_live_history_sync_sidebar_enabled", None)
    if resolved is not None:
        return resolved is True
    requested = getattr(args, "live_history_sync_sidebar", None)
    if requested is not None:
        return requested is True
    return True


def _persist_live_history_sync(
    path, data, *, live_history_sync=None, live_history_sync_sidebar=None
):
    if __package__:
        from . import workspace_preferences
    else:
        import workspace_preferences
    try:
        workspace_preferences.set_preferences(
            path,
            data["id"],
            live_history_sync=live_history_sync,
            live_history_sync_sidebar=live_history_sync_sidebar,
        )
    except workspace_preferences.PreferenceError as error:
        raise BoxError(str(error)) from None
    if live_history_sync is not None:
        startup_output.line(
            "oc-box: Saved workspace live history sync: "
            + ("enabled." if live_history_sync else "disabled.")
            + " Final Quit sync remains enabled.",
            flush=True,
        )
    if live_history_sync_sidebar is not None:
        startup_output.line(
            "oc-box: Saved workspace live history sync sidebar: "
            + ("enabled." if live_history_sync_sidebar else "disabled."),
            flush=True,
        )


def configure_live_history_sync(path, data, args, version, *, saved=None, persist=True):
    """Resolve host-only live background history sync and sidebar policy for an owning V2 launch."""
    if getattr(args, "_live_history_sync_resolved", False):
        return
    if __package__:
        from . import workspace_preferences
    else:
        import workspace_preferences
    requested = getattr(args, "live_history_sync", None)
    sidebar = getattr(args, "live_history_sync_sidebar", None)
    if requested is not None and type(requested) is not bool:
        raise BoxError("Invalid live history sync preference.")
    if sidebar is not None and type(sidebar) is not bool:
        raise BoxError("Invalid live history sync sidebar preference.")
    if is_standalone(data):
        if requested is not None or sidebar is not None:
            raise BoxError(
                "Standalone workspaces do not sync session history to the host."
            )
        args._live_history_sync_enabled = False
        args._live_history_sync_sidebar_enabled = False
        args._live_history_sync_resolved = True
        return
    if requested is not None or sidebar is not None:
        if version is None:
            version = resolve_workspace_version(data, args)
            args._opencode_release = version
        if opencode_compat.major(version) != 2:
            if requested is not None:
                raise BoxError(
                    "--live-history-sync/--no-live-history-sync require native OpenCode 2.x."
                )
            raise BoxError(
                "--live-history-sync-sidebar/--no-live-history-sync-sidebar require native OpenCode 2.x."
            )
    elif version is not None and opencode_compat.major(version) != 2:
        args._live_history_sync_enabled = False
        args._live_history_sync_sidebar_enabled = False
        args._live_history_sync_resolved = True
        return
    try:
        if saved is None:
            saved = workspace_ui_preferences(path, data)
        wanted = (
            saved.get(
                "live_history_sync",
                workspace_preferences.DEFAULT_LIVE_HISTORY_SYNC,
            )
            if requested is None
            else requested
        )
        if sidebar is not None and not wanted:
            raise BoxError(
                "Live history sync sidebar options require --live-history-sync or a saved enabled preference."
            )
        wanted_sidebar = (
            saved.get(
                "live_history_sync_sidebar",
                workspace_preferences.DEFAULT_LIVE_HISTORY_SYNC_SIDEBAR,
            )
            if sidebar is None
            else sidebar
        )
        if persist and (requested is not None or sidebar is not None):
            _persist_live_history_sync(
                path,
                data,
                live_history_sync=requested,
                live_history_sync_sidebar=sidebar,
            )
    except workspace_preferences.PreferenceError as error:
        raise BoxError(str(error)) from None
    args._live_history_sync_enabled = wanted
    args._live_history_sync_sidebar_enabled = wanted_sidebar
    args._live_history_sync_resolved = True


def effective_features_sidebar(args, *, saved=None):
    """Return whether a native V2 TUI client should show the oc-box features sidebar."""
    resolved = getattr(args, "_features_sidebar_enabled", None)
    if resolved is not None:
        return resolved is True
    requested = getattr(args, "features_sidebar", None)
    if requested is not None:
        return requested is True
    if isinstance(saved, dict) and "features_sidebar" in saved:
        return saved["features_sidebar"] is True
    return True


def _persist_features_sidebar(path, data, features_sidebar):
    if __package__:
        from . import workspace_preferences
    else:
        import workspace_preferences
    try:
        workspace_preferences.set_preferences(
            path,
            data["id"],
            features_sidebar=features_sidebar,
        )
    except workspace_preferences.PreferenceError as error:
        raise BoxError(str(error)) from None
    startup_output.line(
        "oc-box: Saved workspace features sidebar: "
        + ("enabled." if features_sidebar else "disabled."),
        flush=True,
    )


def configure_features_sidebar(path, data, args, version, *, saved=None, persist=True):
    """Resolve host-only features sidebar policy for a native V2 TUI launch."""
    if getattr(args, "_features_sidebar_resolved", False):
        return
    if __package__:
        from . import workspace_preferences
    else:
        import workspace_preferences
    requested = getattr(args, "features_sidebar", None)
    if requested is not None and type(requested) is not bool:
        raise BoxError("Invalid features sidebar preference.")
    if requested is not None:
        if version is None:
            version = resolve_workspace_version(data, args)
            args._opencode_release = version
        if opencode_compat.major(version) != 2:
            raise BoxError(
                "--features-sidebar/--no-features-sidebar require native OpenCode 2.x."
            )
    elif version is not None and opencode_compat.major(version) != 2:
        args._features_sidebar_enabled = False
        args._features_sidebar_resolved = True
        return
    try:
        if saved is None:
            saved = workspace_ui_preferences(path, data)
        wanted = (
            saved.get(
                "features_sidebar",
                workspace_preferences.DEFAULT_FEATURES_SIDEBAR,
            )
            if requested is None
            else requested
        )
        if persist and requested is not None:
            _persist_features_sidebar(path, data, requested)
    except workspace_preferences.PreferenceError as error:
        raise BoxError(str(error)) from None
    args._features_sidebar_enabled = wanted
    args._features_sidebar_resolved = True


def _short_oc_box_version():
    """Return numeric MAJOR.MINOR.PATCH for display (no .dev0 or +gHASH suffix)."""
    if __package__:
        from .version_info import get_version_info
    else:
        from version_info import get_version_info
    try:
        raw = get_version_info(APP).get("version")
    except Exception:
        return None
    if not isinstance(raw, str):
        return None
    match = re.match(
        r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:$|[.+])",
        raw,
        re.ASCII,
    )
    return ".".join(match.groups()) if match else None


def _client_features_sidebar_payload(
    args,
    data,
    connection,
    *,
    saved=None,
    ui_owner=False,
    live_sync_active=None,
):
    """Build the closed nonsecret per-client features sidebar snapshot, or None if off."""
    if not effective_features_sidebar(args, saved=saved):
        return None
    if __package__:
        from . import workspace_preferences
    else:
        import workspace_preferences
    saved_map = saved if isinstance(saved, dict) else {}
    if effective_host_drop(args):
        drop_state = "active"
    elif getattr(args, "_host_drop_wanted", False):
        drop_state = "skipped"
    else:
        drop_state = "off"

    if effective_host_clipboard(args):
        clipboard_state = (
            "active" if effective_host_clipboard_symlinks(args) else "active_strict"
        )
    elif getattr(args, "_host_clipboard_wanted", False):
        clipboard_state = "skipped"
    else:
        clipboard_state = "off"

    conn_image_preview = (
        connection.get("image_preview", False)
        if isinstance(connection, dict)
        else False
    )
    if conn_image_preview is True:
        image_preview_state = "active"
    elif not ui_owner and saved_map.get("image_preview") is True:
        image_preview_state = "next_owner"
    else:
        image_preview_state = "off"

    if is_standalone(data):
        live_sync_state = "standalone"
    elif ui_owner:
        if live_sync_active:
            live_sync_state = "active"
        elif effective_live_history_sync(args):
            live_sync_state = "skipped"
        else:
            live_sync_state = "off"
    elif isinstance(connection, dict) and "live_history_sync" in connection:
        if connection["live_history_sync"] is True:
            live_sync_state = "active"
        elif saved_map.get(
            "live_history_sync", workspace_preferences.DEFAULT_LIVE_HISTORY_SYNC
        ):
            live_sync_state = "skipped"
        else:
            live_sync_state = "off"
    else:
        live_sync_state = "off"

    saved_addons = (
        saved_map.get("addons") if isinstance(saved_map.get("addons"), dict) else {}
    )
    if ui_owner:
        activity_state = (
            "armed" if getattr(args, "_activity_timeline", False) else "off"
        )
        inline_state = "armed" if getattr(args, "_inline_timestamps", False) else "off"
    else:
        activity_state = (
            "owner_only" if saved_addons.get("activity-timeline", False) else "off"
        )
        inline_state = (
            "owner_only" if saved_addons.get("inline-timestamps", False) else "off"
        )

    short_version = _short_oc_box_version()
    payload = {
        "v": 1,
        "role": "owner" if ui_owner else "client",
        "features": {
            "host_drop": drop_state,
            "host_clipboard": clipboard_state,
            "host_file_open": "off",
            "image_preview": image_preview_state,
            "live_history_sync": live_sync_state,
            "activity_timeline": activity_state,
            "inline_timestamps": inline_state,
        },
    }
    if short_version is not None:
        payload["version"] = short_version
    return payload


def validate_host_file_open(args, version=None, data=None):
    if getattr(args, "host_file_open", None) is not True:
        return
    if __package__:
        from . import file_preview
    else:
        import file_preview
    reason = file_preview.client_incompatibility(version)
    if reason is not None:
        raise BoxError(
            "--host-file-open requires an interactive stable native OpenCode 2.x "
            f"TUI in direct Konsole or Yakuake ({reason})."
        )
    if getattr(args, "podman_arg", None) or (
        data
        and data.get("podman_args")
        and not getattr(args, "clear_podman_args", False)
    ):
        raise BoxError("--host-file-open cannot be used with custom Podman arguments.")


def configure_host_clipboard(args, version=None):
    """Discover the host helper before unlock/reset, never read its clipboard."""
    if not effective_host_clipboard(args):
        if (
            getattr(args, "host_clipboard", None) is False
            and getattr(args, "host_clipboard_symlinks", None) is not None
        ):
            raise BoxError(
                "Clipboard symlink options require --host-clipboard or a saved enabled preference."
            )
        return None
    validate_host_drop(version)
    if not hasattr(args, "_host_clipboard_reader"):
        if __package__:
            from . import host_clipboard
        else:
            import host_clipboard
        try:
            args._host_clipboard_reader = host_clipboard.preflight()
        except host_clipboard.ClipboardError as error:
            raise HostImportUnavailable(str(error)) from None
    return args._host_clipboard_reader


def effective_host_clipboard(args):
    return bool(
        getattr(args, "_host_clipboard_enabled", getattr(args, "host_clipboard", False))
    )


def effective_host_clipboard_symlinks(args):
    value = getattr(
        args, "_host_clipboard_symlinks", getattr(args, "host_clipboard_symlinks", None)
    )
    return True if value is None else value


def configure_host_clipboard_preferences(path, data, args, version, *, persist=True):
    """Resolve saved future-client policy without ever reading clipboard contents."""
    if getattr(args, "_host_clipboard_resolved", False):
        return
    if __package__:
        from . import workspace_preferences
    else:
        import workspace_preferences
    requested = getattr(args, "host_clipboard", None)
    symlinks = getattr(args, "host_clipboard_symlinks", None)
    if any(
        type(value) is not bool for value in (requested, symlinks) if value is not None
    ):
        raise BoxError("Invalid host clipboard preference.")
    try:
        saved = workspace_preferences.read(path, data["id"])
        wanted = (
            saved.get("host_clipboard", workspace_preferences.DEFAULT_HOST_CLIPBOARD)
            if requested is None
            else requested
        )
        if symlinks is not None and not wanted:
            raise BoxError(
                "Clipboard symlink options require --host-clipboard or a saved enabled preference."
            )
        args._host_clipboard_symlinks = (
            saved.get(
                "host_clipboard_symlinks",
                workspace_preferences.DEFAULT_HOST_CLIPBOARD_SYMLINKS,
            )
            if symlinks is None
            else symlinks
        )
        args._host_clipboard_wanted = wanted
        args._host_clipboard_enabled = wanted
        try:
            if wanted and version is None:
                # Automatic unsupported clients must not add version/helper
                # probes ahead of ordinary credential validation.
                validate_host_drop()
                version = resolve_workspace_version(data, args)
                args._opencode_release = version
            configure_host_clipboard(args, version)
        except BoxError as error:
            args._host_clipboard_enabled = False
            if requested is True or symlinks is not None:
                raise
            report_host_import_refusal("Host clipboard importing", error)
        if persist and (requested is not None or symlinks is not None):
            workspace_preferences.set_preferences(
                path,
                data["id"],
                host_clipboard=requested,
                host_clipboard_symlinks=symlinks,
            )
            startup_output.line(
                "oc-box: Saved workspace host clipboard preferences. "
                "Existing clients keep their current setting.",
                flush=True,
            )
    except workspace_preferences.PreferenceError as error:
        args._host_clipboard_enabled = False
        raise BoxError(str(error)) from None
    args._host_clipboard_resolved = True


def run_native_tui(
    data,
    command,
    connection,
    *,
    host_drop_enabled=False,
    host_drop_required=True,
    host_clipboard_reader=None,
    host_clipboard_symlinks=True,
):
    if not host_drop_enabled and host_clipboard_reader is None:
        return run_tui(command)
    required = host_drop_required or host_clipboard_reader is not None
    try:
        profile = validate_host_drop(str(data.get("opencode_version", "")))
    except BoxError as error:
        if required:
            raise
        report_host_import_refusal("Host file importing", error)
        workspace_service.downgrade_features_sidebar_host_drop(command)
        return run_tui(command)
    if connection is None:
        raise BoxError("Host file drops require an existing private V2 connection.")
    if __package__:
        from . import host_drop
    else:
        import host_drop
    client_started = False
    try:
        with host_drop.Relay(
            sys.modules[__name__],
            data,
            connection,
            profile=profile,
            **(
                {
                    "paths_enabled": host_drop_enabled,
                    "clipboard": host_clipboard_reader,
                    "clipboard_symlinks": host_clipboard_symlinks,
                }
                if host_clipboard_reader is not None
                else {}
            ),
        ) as drops:
            client_started = True
            details = lifecycle_output.feature_details()
            if host_drop_enabled:
                startup_output.line("oc-box: " + host_drop.DROP_ENABLED, flush=True)
                if details:
                    startup_output.line("oc-box: " + host_drop.DROP_DETAILS, flush=True)
            if host_clipboard_reader is not None:
                startup_output.line(
                    "oc-box: " + host_drop.CLIPBOARD_ENABLED, flush=True
                )
                if details:
                    policy = (
                        host_drop.CLIPBOARD_SYMLINKS_WARNING
                        if host_clipboard_symlinks
                        else host_drop.CLIPBOARD_STRICT_WARNING
                    )
                    startup_output.line(
                        "oc-box: " + host_drop.CLIPBOARD_DETAILS, flush=True
                    )
                    startup_output.line("oc-box: " + policy, flush=True)
            return run_tui(command, file_drops=drops)
    except host_drop.DropError as error:
        if (
            isinstance(error, host_drop.TransferStartError)
            and not error.cleanup_verified
        ):
            startup_output.line(
                "oc-box: Temporary import cleanup could not be verified; "
                "container files may remain. No workspace was restarted for cleanup.",
                file=sys.stderr,
                flush=True,
            )
        if not client_started and not required:
            startup_output.line(
                "oc-box: Host importing could not start; opening the ordinary native TUI. "
                "The workspace preference is unchanged.",
                flush=True,
            )
            workspace_service.downgrade_features_sidebar_host_drop(command)
            return run_tui(command)
        if not client_started:
            raise BoxError(
                "Private host importing could not start; no workspace restart was attempted."
            ) from None
        raise BoxError(
            "Host importing failed after launch; no automatic retry or workspace restart was attempted."
        ) from None


def _state_path():
    return Path(
        os.environ.get(
            "OC_BOX_STATE_HOME",
            str(
                Path(
                    os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local/state"))
                )
                / "oc-box"
            ),
        )
    ).expanduser()


def state_root():
    return _state_path().resolve()


_ARCHIVE_CHUNK_BYTES = 512 * 1024


def _json_byte_chunks(value):
    """Keep the original archive bytes without hashing every JSON token."""
    if (
        type(value) is dict
        and "messages" in value
        and type(value["messages"]) is list
        and value["messages"]
        and all(type(key) is str for key in value)
    ):
        encode_indent = json.JSONEncoder(indent=2).encode
        dumps = json.dumps
        items = list(value.items())
        last_item = len(items) - 1
        parts = ["{\n"]
        size = 2
        for idx, (key, item_value) in enumerate(items):
            comma = ",\n" if idx < last_item else "\n"
            key_prefix = "  " + dumps(key) + ": "
            if key == "messages":
                prefix = key_prefix + "[\n"
                parts.append(prefix)
                size += len(prefix)
                last_msg = len(item_value) - 1
                for m_idx, msg in enumerate(item_value):
                    rendered = (
                        "    "
                        + encode_indent(msg).replace("\n", "\n    ")
                        + (",\n" if m_idx < last_msg else "\n  ]" + comma)
                    )
                    if size + len(rendered) >= _ARCHIVE_CHUNK_BYTES:
                        if parts:
                            yield "".join(parts).encode("utf-8")
                            parts.clear()
                            size = 0
                        if len(rendered) >= _ARCHIVE_CHUNK_BYTES:
                            yield rendered.encode("utf-8")
                            continue
                    parts.append(rendered)
                    size += len(rendered)
            else:
                rendered = (
                    key_prefix + encode_indent(item_value).replace("\n", "\n  ") + comma
                )
                if size + len(rendered) >= _ARCHIVE_CHUNK_BYTES:
                    if parts:
                        yield "".join(parts).encode("utf-8")
                        parts.clear()
                        size = 0
                    if len(rendered) >= _ARCHIVE_CHUNK_BYTES:
                        yield rendered.encode("utf-8")
                        continue
                parts.append(rendered)
                size += len(rendered)
        parts.append("}\n")
        yield "".join(parts).encode("utf-8")
        return
    fragments = json.JSONEncoder(indent=2).iterencode(value)
    parts, size = [], 0
    for fragment in fragments:
        # The default encoder emits ASCII; join before encoding to avoid
        # per-token byte allocations, hashes, and file writes.
        if size + len(fragment) > 65536:
            if parts:
                yield "".join(parts).encode("utf-8")
                parts.clear()
                size = 0
            if len(fragment) >= 65536:
                yield fragment.encode("utf-8")
                continue
        parts.append(fragment)
        size += len(fragment)
    parts.append("\n")
    yield "".join(parts).encode("utf-8")


@contextlib.contextmanager
def _atomic_json_file(
    path, *, binary=False, durable=False, publish_gate=None, replace=True
):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        mode = "xb" if binary else "x"
        options = {} if binary else {"encoding": "utf-8"}
        with tmp.open(mode, **options) as stream:
            os.chmod(tmp, 0o600)
            yield stream
            if durable:
                stream.flush()
                os.fsync(stream.fileno())
        if publish_gate is None and replace:
            tmp.replace(path)
        else:
            # A guarded publisher stages and syncs its bytes before taking
            # the stop-admission lock. Hold it only for publication.
            with (
                publish_gate() if publish_gate is not None else contextlib.nullcontext()
            ):
                if replace:
                    tmp.replace(path)
                else:
                    os.link(tmp, path, follow_symlinks=False)
                    tmp.unlink()
        if durable:
            fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    finally:
        tmp.unlink(missing_ok=True)


def atomic_json(path, value, *, durable=False, checksum=False, publish_gate=None):
    """Write the usual JSON bytes, optionally hashing and syncing the write."""
    path = Path(path)
    if (
        path.name == "workspace.json"
        and runtime_safeguard.entrypoint_migration.durable_registry(value)
    ):
        durable = True
    digest = hashlib.sha256() if checksum else None
    with _atomic_json_file(
        path, binary=checksum, durable=durable, publish_gate=publish_gate
    ) as stream:
        if digest is None:
            json.dump(value, stream, indent=2)
            stream.write("\n")
        else:
            for chunk in _json_byte_chunks(value):
                digest.update(chunk)
                stream.write(chunk)
    return digest.hexdigest() if digest is not None else None


def read_json(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError) as exc:
        raise BoxError(f"Cannot read {path}: {exc}") from exc


def host_default(os_release=Path("/etc/os-release")):
    try:
        values = dict(
            line.split("=", 1)
            for line in os_release.read_text().splitlines()
            if "=" in line
        )
        distro = values.get("ID", "").strip('"')
        version = values.get("VERSION_ID", "").strip('"')
    except OSError:
        return "tumbleweed"
    if distro in ("opensuse-tumbleweed", "opensuse-slowroll"):
        return "tumbleweed"
    if distro.startswith("opensuse"):
        return "leap"
    if distro == "ubuntu" and version != "24.04":
        return "ubuntu"
    return (
        ALIASES.get(distro, distro)
        if ALIASES.get(distro, distro) in DISTROS
        else "tumbleweed"
    )


def distro_name(name):
    value = ALIASES.get(name, name)
    if value not in DISTROS:
        raise BoxError(
            f"Unknown distro {name!r}. Run 'oc-box distros' for supported choices."
        )
    return value


@contextlib.contextmanager
def captured_output(*, private=False):
    if private or credentials.has_unlocked_values():
        # Captured subprocess output may contain a delivered credential. An
        # anonymous in-memory regular file preserves mainline's large-stdout
        # behavior without spilling that output to a plaintext temp file.
        try:
            fd = private_memory.create("oc-box-private-output")
        except OSError as exc:
            raise BoxError(private_memory.error_message()) from exc
        with os.fdopen(fd, "w+b") as stream:
            yield stream
    else:
        with tempfile.TemporaryFile() as stream:
            yield stream


def check_private_output():
    """Probe private capture before an owning launch changes its environment."""
    try:
        private_memory.check()
    except OSError as exc:
        raise BoxError(private_memory.error_message()) from exc


def _run_npm_with_details(invoke, command, options, stage, step, *, live):
    """Keep the original invocation and its exit authoritative."""
    activity = lifecycle_output.preparation_detail
    observe = None
    stack = contextlib.ExitStack()
    activity(stage, step, "launcher", "started")
    try:
        if not live:
            try:
                if __package__:
                    from . import preparation_capture
                else:
                    import preparation_capture
                observe = stack.enter_context(preparation_capture.capture_npm())
                if observe is not None:
                    stdout, stderr = observe.outputs
                    options = {**options, "stdout": stdout, "stderr": stderr}
            except Exception:
                # Set up diagnostics, or use the original quiet execution once.
                observe = None
        if observe is None:
            activity(stage, step, "launcher", "unavailable")
            lifecycle_output.preparation_diagnostics_unavailable()
        started = time.monotonic()
        try:
            result = invoke(command, text=True, **options)
            duration_ms = int((time.monotonic() - started) * 1000)
        except subprocess.TimeoutExpired:
            activity(stage, step, "launcher", "timeout")
            raise
        except OSError:
            activity(stage, step, "launcher", "failure")
            raise
    finally:
        try:
            stack.close()
            if observe is not None:
                for source, code, count in observe.records:
                    activity(stage, step, source, code, count=count)
                if observe.unavailable:
                    activity(stage, step, "launcher", "unavailable")
                    lifecycle_output.preparation_diagnostics_unavailable()
        except (Exception, KeyboardInterrupt):
            with contextlib.suppress(KeyboardInterrupt):
                lifecycle_output.preparation_diagnostics_unavailable()
    activity(
        stage,
        step,
        "launcher",
        "failure" if result.returncode else "success",
        exit_code=result.returncode if -255 <= result.returncode <= 255 else None,
        duration_ms=duration_ms,
    )
    return result


def run(
    argv,
    *,
    capture=False,
    check=True,
    private=False,
    preparation=None,
    detail_step=None,
    action_deadline=None,
    **kwargs,
):
    remaining = history_recovery.remaining()
    if remaining is not None:
        requested = kwargs.get("timeout")
        kwargs["timeout"] = min(requested, remaining) if requested else remaining
    if getattr(argv, "environment", None) is not None:
        kwargs.setdefault("env", argv.environment)
    if kwargs.get("cwd"):
        kwargs["env"] = {
            **kwargs.get("env", os.environ),
            "PWD": str(Path(kwargs["cwd"]).resolve()),
        }
    tracked_preparation = (
        preparation is not None
        and not capture
        and not private
        and lifecycle_output.preparing_environment()
        and history_recovery.FENCE.get() is None
    )
    details = {}
    try:
        command = [str(x) for x in argv]
        invoke = (
            history_recovery.run_fenced
            if history_recovery.FENCE.get() is not None
            else subprocess.run
        )
        guarded = runtime_safeguard.current()
        guarded = runtime_safeguard.current()
        reviewed_engine = runtime_safeguard.reviewed_engine()
        command_engine = getattr(argv, "reviewed_engine", None)
        if command_engine is not None and command_engine is not reviewed_engine:
            raise BoxError("Guarded Podman command lost its reviewed engine.")
        if action_deadline is not None:
            if history_recovery.FENCE.get() is None or guarded is not None:
                raise history_recovery.RecoveryError("invalid-command-scope")
            kwargs["action_deadline"] = action_deadline
        if (
            _GUARDED_PURGE_HISTORY.get() is not None
            and command
            and Path(command[0]).name == "podman"
        ):
            raise BoxError(
                "Ambient Podman is not available during guarded purge history."
            )
        if reviewed_engine is not None and (
            command[:1] == ["podman"] or command_engine is not None
        ):
            box = sys.modules[__name__]
            if kwargs.get("cwd") not in (None, "/") or "executable" in kwargs:
                raise BoxError("Conflicting reviewed Podman engine selection.")
            if isinstance(argv, ContainerCommand):
                if command_engine is None:
                    raise BoxError("Guarded Podman command lost its reviewed engine.")
                kwargs.update(argv.engine_spawn_options)
                environment = kwargs.get("env") or {}
                if any(
                    environment.get(key) != value
                    for key, value in reviewed_engine.environment
                ):
                    raise BoxError("Guarded Podman command lost its local environment.")
            else:
                command = reviewed_engine.command(box, command)
                kwargs.update(cwd="/", env=dict(reviewed_engine.environment))
        elif (
            guarded
            and guarded.engine_env is not None
            and command
            and Path(command[0]).name == "podman"
        ):
            if isinstance(argv, ContainerCommand):
                environment = kwargs.get("env") or {}
                if command[1:2] != ["--remote=false"] or any(
                    environment.get(key) != value
                    for key, value in guarded.engine_env.items()
                ):
                    raise BoxError(
                        "Guarded Podman command lost its local engine binding."
                    )
            else:
                # Direct inspection, preparation and cleanup—including after
                # retirement clears its registry marker—stay on the pinned store.
                if command[1:2] != ["--remote=false"]:
                    command.insert(1, "--remote=false")
                kwargs["env"] = guarded.engine_env
        if (
            guarded
            and guarded.launching
            and history_recovery.FENCE.get() is None
            and (
                getattr(argv, "guarded_spawn", False)
                or command[0] == guarded.host.command(sys.modules[__name__])
            )
        ):

            def invoke(command, **options):
                return history_recovery.run_admitted(
                    command, lambda: guarded.spawn(sys.modules[__name__]), **options
                )

        if (
            command
            and Path(command[0]).name == "podman"
            and os.geteuid() != 0
            and not any(arg.startswith("--root=") for arg in command[1:])
        ):
            src_env = os.environ if kwargs.get("env") is None else kwargs["env"]
            s_conf = src_env.get("CONTAINERS_STORAGE_CONF")
            if s_conf:
                xdg = src_env.get("XDG_CONFIG_HOME") or (
                    os.path.join(src_env["HOME"], ".config")
                    if src_env.get("HOME")
                    else ""
                )
                if xdg and s_conf == os.path.join(xdg, "containers", "storage.conf"):
                    cleaned = dict(src_env)
                    cleaned.pop("CONTAINERS_STORAGE_CONF", None)
                    kwargs["env"] = cleaned

        stdin_prefix = getattr(argv, "stdin_prefix", b"")
        if stdin_prefix:
            if kwargs.get("stdin") is not None:
                raise BoxError(
                    "ContainerCommand stdin_prefix cannot be combined with explicit stdin."
                )
            existing_input = kwargs.get("input")
            if capture or isinstance(existing_input, str):
                kwargs["input"] = stdin_prefix.decode("utf-8") + (existing_input or "")
            else:
                kwargs["input"] = bytes(stdin_prefix) + (existing_input or b"")
        if capture:
            # Mainline OpenCode can truncate large exports when stdout is a
            # pipe. Use regular files for captured CLI output instead.
            with (
                captured_output(private=private) as output,
                captured_output(private=private) as errors,
            ):
                result = invoke(
                    command, text=True, stdout=output, stderr=errors, **kwargs
                )
                output.seek(0)
                errors.seek(0)
                result.stdout = output.read().decode("utf-8")
                result.stderr = errors.read().decode("utf-8", errors="replace")
        elif tracked_preparation:
            # The selected setup tools already ran noninteractively. Don't
            # route raw output or interactive/native subprocesses to disk.
            live = lifecycle_output.live_preparation_output()
            if not live:
                kwargs.update(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if "input" not in kwargs and "stdin" not in kwargs:
                    kwargs["stdin"] = subprocess.DEVNULL
            with (
                lifecycle_output.preparation(preparation) as details,
                _startup_tool_output() if live else contextlib.nullcontext(),
            ):
                try:
                    if (
                        preparation in ("plugin-dependencies", "native-cli-install")
                        and detail_step
                        in ("npm-cli-install", "npm-lock", "npm-install")
                        and lifecycle_output.details_enabled()
                    ):
                        result = _run_npm_with_details(
                            invoke, command, kwargs, preparation, detail_step, live=live
                        )
                    else:
                        result = invoke(command, text=True, **kwargs)
                except subprocess.TimeoutExpired:
                    details["reason"] = "timeout"
                    raise
                except OSError:
                    details["reason"] = "io"
                    raise
                details.update(
                    outcome="failure" if result.returncode else "success",
                    exit_code=result.returncode
                    if -255 <= result.returncode <= 255
                    else None,
                )
        else:
            result = invoke(command, text=True, **kwargs)
    except FileNotFoundError as exc:
        raise BoxError(f"Executable not found: {argv[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        if tracked_preparation:
            task = lifecycle_output.preparation_label(preparation)
            hint = lifecycle_output.preparation_failure_hint(details)
            raise BoxError(f"{task} timed out. {hint}") from exc
        raise BoxError(
            f"{argv[0]} exceeded its {exc.timeout}s timeout; operation stopped."
        ) from exc
    history_recovery.remaining()
    if check and result.returncode:
        if tracked_preparation:
            task = lifecycle_output.preparation_label(preparation)
            hint = lifecycle_output.preparation_failure_hint(details)
            raise BoxError(f"{task} failed (exit {result.returncode}). {hint}")
        detail = (
            (result.stderr or result.stdout or "").strip()
            if capture and not private
            else ""
        )
        detail = credentials.redact(detail)
        raise BoxError(
            f"{argv[0]} failed (exit {result.returncode})"
            + (f": {detail}" if detail else "")
        )
    return result


_DEFAULT_RUN = run


def podman(*args, **kwargs):
    if _QUIET_SYNC_BINDING.get() is not None:
        # All direct engine calls in the bound ordinary sync use the same local
        # discovery selectors as admission and the optional quiet helper.
        kwargs["env"] = maintenance_host_env()
    return run(["podman", *args], **kwargs)


def check_backend(*, env=None, feature="maintenance", local_only=False):
    try:
        dependencies.require(feature)
    except dependencies.DependencyError as exc:
        raise BoxError(str(exc)) from exc
    if os.geteuid() == 0:
        raise BoxError(
            "Run oc-box as your regular user, without sudo (rootless Podman is required)."
        )
    result = podman(
        *(("--remote=false",) if local_only else ()),
        "info",
        "--format",
        "{{.Host.Security.Rootless}}",
        capture=True,
        **({"env": env} if env is not None else {}),
    )
    if result.stdout.strip() != "true":
        raise BoxError("Podman is not operating rootlessly.")


def check_resource_controllers(
    data,
    *,
    cgroup_root=Path("/sys/fs/cgroup"),
    uid=None,
    engine_env=None,
    bound_info=None,
):
    """Check the user manager, not kernel-global controller availability.

    On openSUSE the kernel supports memory/cpu but a vendor drop-in clears
    systemd delegation. runc then reports a misleading missing executable when
    it cannot open memory.swap.max in the newly created container cgroup.
    """
    uid = os.getuid() if uid is None else uid
    service = (
        cgroup_root
        / f"user.slice/user-{uid}.slice/user@{uid}.service/cgroup.controllers"
    )
    try:
        available = set(service.read_text().split())
    except FileNotFoundError:
        # Non-systemd layouts: ask Podman about its effective controllers.
        query = ("info", "--format", "{{json .Host.CgroupControllers}}")
        if bound_info is not None:
            controllers = json.loads(bound_info(*query))
        else:
            result = podman(
                *(("--remote=false",) if engine_env is not None else ()),
                *query,
                capture=True,
                **({"env": engine_env} if engine_env is not None else {}),
            )
            controllers = json.loads(result.stdout)
        if not isinstance(controllers, list) or not all(
            isinstance(item, str) for item in controllers
        ):
            raise BoxError("Cannot determine delegated cgroup controllers from Podman.")
        available = set(controllers)
    required = {"pids"}
    if data.get("cpus") not in (None, "0", 0):
        required.add("cpu")
    if data.get("memory") not in (None, "0", 0):
        required.add("memory")
    missing = required - available
    if missing:
        raise BoxError(
            "Rootless Podman is missing delegated cgroup controllers: "
            + ", ".join(sorted(missing))
            + ". Available: "
            + (", ".join(sorted(available)) or "none")
            + ".\n"
            "On openSUSE, a vendor user@.service drop-in clears delegation. Run in a host terminal:\n"
            f"  sudo systemctl edit user@{uid}.service --drop-in=90-oc-box-delegate.conf\n"
            "Add these two lines to the override:\n"
            "  [Service]\n"
            "  Delegate=cpu cpuset io memory pids\n"
            "Then run 'sudo systemctl daemon-reload' and reboot (or fully end and restart the user manager).\n"
            "Retry the same oc-box command afterward; no reset/purge is needed. Resource limits remain enabled."
        )


def workspace_paths():
    return sorted((state_root() / "workspaces").glob("*/workspace.json"))


def registered_projects(project):
    project = str(Path(project).resolve())
    return [
        (path, data)
        for path in workspace_paths()
        if (data := read_json(path)).get("project") == project
    ]


def missing_marker_error(project, matches):
    choices = "\n".join(
        f"  {data['id']}  session={session_state(path).get('last') or 'none'}"
        for path, data in matches
    )
    commands = "\n".join(
        f"  oc-box repair --workspace {data['id']}" for _, data in matches
    )
    return BoxError(
        f"Project marker is missing, but existing workspace(s) already reference {project}:\n{choices}\n"
        "Refusing to create a duplicate environment. Check 'oc-box --status' and choose the workspace to recover.\n"
        f"Exit/stop its launcher and restore its marker explicitly with:\n{commands}\n"
        "If this is deliberately a different project, preserve any needed history and purge the old workspace by ID first (without --all)."
    )


_PROTECTED_SYSTEM_ROOTS = (
    Path("/etc"),
    Path("/proc"),
    Path("/sys"),
    Path("/dev"),
    Path("/run"),
)


def _xdg_absolute_dir(env_name):
    raw = os.environ.get(env_name, "")
    if not raw:
        return None
    candidate = Path(raw)
    return candidate if candidate.is_absolute() else None


def _protected_host_roots():
    home = Path.home()
    roots = [
        state_root(),
        APP,
        home / ".local/share/oc-box",
        home / ".config/oc-box",
        home / ".config/opencode",
        home / ".local/share/opencode",
        home / ".local/state/opencode",
        vault.vault_path().parent,
        home / ".local/share/containers",
        home / ".ssh",
        home / ".gnupg",
    ]
    xdg_data = _xdg_absolute_dir("XDG_DATA_HOME")
    if xdg_data is not None:
        roots.extend(
            (
                xdg_data / "oc-box",
                xdg_data / "opencode",
                xdg_data / "containers",
            )
        )
    xdg_config = _xdg_absolute_dir("XDG_CONFIG_HOME")
    if xdg_config is not None:
        roots.extend(
            (
                xdg_config / "oc-box",
                xdg_config / "opencode",
            )
        )
    xdg_state = _xdg_absolute_dir("XDG_STATE_HOME")
    if xdg_state is not None:
        roots.append(xdg_state / "opencode")
    xdg_runtime = _xdg_absolute_dir("XDG_RUNTIME_DIR")
    if xdg_runtime is not None:
        roots.append(xdg_runtime / f"oc-box-live-{os.getuid()}")
    return tuple(roots)


def validate_project(path):
    project = Path(path).expanduser().resolve(strict=True)
    protected = {
        Path("/"),
        Path("/home"),
        Path.home().resolve(),
        state_root().resolve(),
    }
    if not project.is_dir() or project in protected:
        raise BoxError(
            "Choose a dedicated project directory, not /, /home, your home, or oc-box state."
        )
    if __package__:
        from .paths import web_tls_home
    else:
        from paths import web_tls_home
    web_tls = web_tls_home()
    for resolved in {Path(os.path.abspath(web_tls)), web_tls.resolve()}:
        if resolved.is_relative_to(project) or project.is_relative_to(resolved):
            raise BoxError("Project would expose private host web TLS files.")
    for system_root in _PROTECTED_SYSTEM_ROOTS:
        for resolved in {system_root, system_root.resolve()}:
            if resolved.is_relative_to(project) or project.is_relative_to(resolved):
                raise BoxError(
                    f"Project would expose protected host system directory: {system_root}"
                )
    for private in _protected_host_roots():
        for resolved in {Path(os.path.abspath(private)), private.resolve()}:
            if resolved.is_relative_to(project) or project.is_relative_to(resolved):
                raise BoxError(
                    f"Project would expose trusted application/state files: {private}"
                )
    # Podman volume syntax uses ':' and ',' as separators.
    if any(char in str(project) for char in (":", ",", "\n", "\r")):
        raise BoxError("Project path must not contain colons, commas, or line breaks.")
    return project


_MARKER_MAX_BYTES = 64


def read_workspace_marker(project):
    """Read project/.oc-box-id via a pinned dir_fd with O_NOFOLLOW and bounded size."""
    project_path = Path(project)
    marker = project_path / MARKER
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        dir_fd = os.open(project_path, dir_flags)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return None
        if exc.errno == errno.ELOOP or (
            exc.errno == errno.ENOTDIR and project_path.is_symlink()
        ):
            raise BoxError(
                f"Workspace directory must not be a symlink: {project_path}"
            ) from None
        raise BoxError(
            f"Cannot safely open workspace directory: {project_path}"
        ) from None
    fd = None
    try:
        try:
            fd = os.open(
                MARKER,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                dir_fd=dir_fd,
            )
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                return None
            if exc.errno == errno.ELOOP:
                raise BoxError(
                    f"Workspace marker must be a regular file, not a symlink: {marker}"
                ) from None
            if exc.errno in (errno.EISDIR, errno.ENXIO, errno.ENOTDIR):
                raise BoxError(
                    f"Workspace marker must be a regular file: {marker}"
                ) from None
            raise BoxError(f"Cannot read workspace marker: {marker}") from None
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BoxError(f"Workspace marker must be a regular file: {marker}")
        if st.st_nlink != 1:
            raise BoxError(
                f"Workspace marker must be a single-link regular file: {marker}"
            )
        if st.st_size > _MARKER_MAX_BYTES:
            raise BoxError(f"Invalid workspace marker: {marker}")
        chunks = bytearray()
        while len(chunks) <= _MARKER_MAX_BYTES:
            chunk = os.read(fd, _MARKER_MAX_BYTES + 1 - len(chunks))
            if not chunk:
                break
            chunks.extend(chunk)
        if len(chunks) > _MARKER_MAX_BYTES:
            raise BoxError(f"Invalid workspace marker: {marker}")
        try:
            return chunks.decode("utf-8").strip()
        except UnicodeDecodeError:
            raise BoxError(f"Invalid workspace marker: {marker}") from None
    finally:
        if fd is not None:
            os.close(fd)
        os.close(dir_fd)


class _InvalidWorkspaceRegistration(BoxError):
    def __init__(self, path):
        self.path = path
        super().__init__("The selected workspace registration is invalid.")


def _read_workspace_selection(path, *, require_project=False):
    data = read_json(path)
    if type(data) is not dict or (
        require_project and type(data.get("project")) is not str
    ):
        raise _InvalidWorkspaceRegistration(path)
    return data


def find_workspace(project=None, workspace_id=None, *, allow_identity_change=False):
    if workspace_id:
        if not re.fullmatch(r"[0-9a-f]{32}", workspace_id):
            raise BoxError("Invalid workspace ID.")
        path = state_root() / "workspaces" / workspace_id / "workspace.json"
        if not path.exists():
            raise BoxError(f"Workspace not found: {workspace_id}")
        return path, _read_workspace_selection(path)
    project = Path(project or Path.cwd()).resolve()
    marker = project / MARKER
    ident = read_workspace_marker(project)
    if ident is None:
        matches = registered_projects(project)
        if matches:
            if allow_identity_change and len(matches) == 1:
                return matches[0]
            raise missing_marker_error(project, matches)
        return None, None
    if not re.fullmatch(r"[0-9a-f]{32}", ident):
        raise BoxError(f"Invalid workspace marker: {marker}")
    path = state_root() / "workspaces" / ident / "workspace.json"
    if not path.exists():
        raise BoxError(
            f"Workspace marker has no matching host registry at {path}. "
            "Restore the registry or check OC_BOX_STATE_HOME/XDG_STATE_HOME before creating a new workspace."
        )
    data = _read_workspace_selection(path, require_project=True)
    if data["project"] != str(project):
        raise BoxError(
            "Workspace marker belongs to another directory; copied markers cannot authorize mounts."
        )
    identity, stable = workspace_identity.snapshot(project)
    if not allow_identity_change and not workspace_identity.matches(
        data, identity, stable
    ):
        raise BoxError(
            "Project directory identity changed; it may have been replaced or its filesystem identity changed.\n"
            f"Recorded device/inode: {data['project_identity']}; current: {identity}.\n"
            + (
                "This older registration has no stable filesystem baseline; one explicit repair will record it when supported.\n"
                if workspace_identity.STABLE_IDENTITY_KEY not in data
                and identity[1] == data["project_identity"][1]
                else ""
            )
            + "To reconnect this directory to its existing environment and sessions, run in a host terminal:\n"
            f"  oc-box repair --project {shlex.quote(str(project))}\n"
            "Then retry the original command."
        )
    return path, data


def create_workspace(project, distro, *, extra=None):
    ident = uuid.uuid4().hex
    root = state_root()
    if not root.exists():
        root.mkdir(parents=True, mode=0o700)
    workspaces_dir = root / "workspaces"
    if not workspaces_dir.exists():
        workspaces_dir.mkdir(mode=0o700)
    folder = workspaces_dir / ident
    folder.mkdir(mode=0o700)
    (folder / "controller").mkdir(mode=0o700)
    data = {
        "version": 2,
        "id": ident,
        "project": str(project),
        "distro": distro,
        "image": DISTROS[distro][0],
        "container": "oc-box-" + ident,
        "home_volume": "oc-box-home-" + ident,
        "home": str(Path.home()),
        "created": int(time.time()),
        "cpus": "4",
        "memory": "8g",
        "pids": 2048,
    }
    if extra:
        updates = extra(ident) if callable(extra) else extra
        data.update(updates)
    workspace_identity.record(data, *workspace_identity.snapshot(project))
    path = folder / "workspace.json"
    atomic_json(path, data)
    try:
        with (project / MARKER).open("x") as stream:
            stream.write(ident + "\n")
    except OSError:
        path.unlink()
        raise
    return path, data


@contextlib.contextmanager
def workspace_lock(path):
    with path.with_name("lock").open("a+") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise BoxError(
                "This workspace already has an active oc-box process. Exit it before changing its environment."
            ) from exc
        with workspace_service._hold_lifecycle_scope(path, stream):
            yield


def repair_workspace(path, data):
    project = validate_project(data["project"])
    marker = project / MARKER
    missing = not marker.exists() and not marker.is_symlink()
    if not missing:
        marker_path, _ = find_workspace(project, allow_identity_change=True)
        if marker_path != path:
            raise BoxError(
                "Project marker does not match the selected workspace; refusing to repair."
            )
    identity, stable = workspace_identity.snapshot(project)
    if (
        not missing
        and data["project_identity"] == identity
        and data.get(workspace_identity.STABLE_IDENTITY_KEY) == stable
    ):
        print("Project directory identity already matches; no repair needed.")
        return
    info = inspect_owned(data)
    if info and info["State"]["Running"]:
        raise BoxError(
            "Container is running. Exit its launcher or run "
            f"'oc-box stop --workspace {data['id']}' before repairing."
        )
    if missing:
        with marker.open("x") as stream:
            stream.write(data["id"] + "\n")
    workspace_identity.record(data, identity, stable)
    atomic_json(path, data)
    print(
        "Workspace identity repaired"
        + (" and missing marker restored" if missing else "")
        + "; existing environment and sessions retained.\n"
        f"Resume with: oc-box --project {shlex.quote(str(project))} --resume"
    )


def refresh_workspace_identity(path, data):
    """Migrate diagnostics/legacy metadata only after a fully verified lookup.

    Called under the workspace lock; read-only list/status never rewrite state.
    A legacy device mismatch cannot be upgraded automatically without a prior
    stable baseline and is directed to explicit repair instead.
    """
    selected, _ = find_workspace(data["project"])
    if selected != path:
        raise BoxError("Project marker does not match the selected workspace.")
    identity, stable = workspace_identity.snapshot(data["project"])
    if not workspace_identity.matches(data, identity, stable):
        raise BoxError(
            "Project identity changed during verification; use explicit repair after checking the project."
        )
    if (
        data["project_identity"] != identity
        or data.get(workspace_identity.STABLE_IDENTITY_KEY) != stable
    ):
        workspace_identity.record(data, identity, stable)
        atomic_json(path, data)


def inspect_owned(data, *, env=None, local_only=False, private=False, timeout=None):
    options = {"env": env} if env is not None else {}
    if private:
        options["private"] = True
    if timeout is not None:
        options["timeout"] = timeout
    prefix = ("--remote=false",) if local_only else ()
    result = podman(
        *prefix,
        "container",
        "inspect",
        data["container"],
        capture=True,
        check=False,
        **options,
    )
    if result.returncode:
        exists = podman(
            *prefix,
            "container",
            "exists",
            data["container"],
            capture=True,
            check=False,
            **options,
        )
        if exists.returncode == 1:
            return None
        raise BoxError(f"Cannot inspect container: {result.stderr.strip()}")
    info = json.loads(result.stdout)[0]
    if info.get("Config", {}).get("Labels", {}).get(LABEL) != data["id"]:
        raise BoxError("Container ownership label mismatch; refusing to manage it.")
    return info


_PODMAN_ARG_BOOLEAN_ALLOWLIST = frozenset(
    {
        "--read-only",
        "--read-only-tmpfs",
        "--no-hosts",
        "--no-healthcheck",
        "--http-proxy",
        "--oom-kill-disable",
        "--privileged",
        "--tty",
        "--interactive",
    }
)


def _looks_like_host_path(source):
    return source.startswith(("/", ".", "~")) or "/" in source


def _validate_podman_bind_source(raw_source):
    if not raw_source or any(char in raw_source for char in ("\x00", "\r", "\n")):
        raise BoxError("Invalid host mount source in --podman-arg.")
    try:
        expanded = Path(raw_source).expanduser()
        candidates = {Path(os.path.abspath(expanded)), expanded.resolve()}
        if raw_source == "~" or raw_source.startswith("~/"):
            home_expanded = (
                Path.home() if raw_source == "~" else Path.home() / raw_source[2:]
            )
            candidates.add(Path(os.path.abspath(home_expanded)))
            candidates.add(home_expanded.resolve())
    except (OSError, RuntimeError):
        raise BoxError(
            "Cannot safely resolve host mount source in --podman-arg."
        ) from None
    if __package__:
        from .paths import web_tls_home
    else:
        from paths import web_tls_home
    xdg_runtime = _xdg_absolute_dir("XDG_RUNTIME_DIR")
    protected_roots = (
        web_tls_home(),
        *_PROTECTED_SYSTEM_ROOTS,
        *((xdg_runtime,) if xdg_runtime is not None else ()),
        *_protected_host_roots(),
    )
    for candidate in candidates:
        for private in protected_roots:
            try:
                resolved_roots = {Path(os.path.abspath(private)), private.resolve()}
            except (OSError, RuntimeError):
                raise BoxError(
                    "Cannot safely verify protected host roots for --podman-arg."
                ) from None
            for resolved in resolved_roots:
                if resolved.is_relative_to(candidate) or candidate.is_relative_to(
                    resolved
                ):
                    raise BoxError(
                        f"--podman-arg mount source would expose protected host path: {private}"
                    )


def _validate_podman_volume_name(source):
    if source.strip().lower().startswith("oc-box-"):
        raise BoxError(
            "oc-box-managed named volumes cannot be mounted through --podman-arg."
        )


def _validate_podman_glob_source(pattern):
    if not pattern or any(char in pattern for char in ("\x00", "\r", "\n")):
        raise BoxError("Invalid host mount source in --podman-arg.")
    expanded = os.path.expanduser(pattern)
    parts = Path(expanded).parts
    if ".." in parts or ".." in pattern.split("/"):
        raise BoxError(
            "Parent directory traversal ('..') is not allowed in --podman-arg glob mount source."
        )
    # Check both the static parent prefix before any glob wildcard and any existing matches.
    prefix_parts = []
    for part in parts:
        if any(meta in part for meta in ("*", "?", "[")):
            break
        prefix_parts.append(part)
    if prefix_parts:
        _validate_podman_bind_source(str(Path(*prefix_parts)))
    else:
        _validate_podman_bind_source(expanded)
    for match in glob.glob(expanded):
        _validate_podman_bind_source(match)


def _validate_podman_overlay_options(option_str):
    for item in option_str.split(","):
        key, sep, val = item.partition("=")
        if not sep:
            continue
        key_lower = key.strip().lower()
        if key_lower in ("upperdir", "workdir"):
            if not val:
                raise BoxError(f"Invalid {key_lower} path in --podman-arg.")
            _validate_podman_bind_source(val)
        elif key_lower == "lowerdir":
            if not val:
                raise BoxError("Invalid lowerdir path in --podman-arg.")
            for part in val.split(":"):
                if not part:
                    raise BoxError("Invalid lowerdir path in --podman-arg.")
                _validate_podman_bind_source(part)


def _validate_podman_volume_arg(spec):
    if not spec:
        raise BoxError(
            "--podman-arg=--volume requires a non-empty volume specification."
        )
    parts = spec.split(":")
    if len(parts) < 2:
        # Anonymous container-only volume path (e.g. --volume=/cache).
        return
    source = parts[0]
    if not source:
        raise BoxError("Invalid --volume specification in --podman-arg.")
    if _looks_like_host_path(source):
        _validate_podman_bind_source(source)
    else:
        _validate_podman_volume_name(source)
    if len(parts) >= 3:
        _validate_podman_overlay_options(":".join(parts[2:]))


def _validate_podman_mount_arg(spec):
    if not spec:
        raise BoxError("--podman-arg=--mount requires a non-empty mount specification.")
    try:
        rows = list(csv.reader([spec], strict=True))
    except csv.Error:
        raise BoxError("Invalid --mount CSV specification in --podman-arg.") from None
    if len(rows) != 1 or not rows[0]:
        raise BoxError("Invalid --mount specification in --podman-arg.")
    mount_type = ""
    sources = []
    device_sources = []
    overlay_options = []
    for field in rows[0]:
        if not field:
            continue
        if '"' in field:
            raise BoxError("Mid-field quotes are not allowed in --podman-arg=--mount.")
        key, sep, val = field.partition("=")
        key_lower = key.strip().lower()
        if key_lower == "type":
            if not sep or not val:
                raise BoxError("Invalid --mount type in --podman-arg.")
            mount_type = val.strip().lower()
        elif key_lower in ("src", "source"):
            if not sep or not val:
                raise BoxError("Invalid --mount source in --podman-arg.")
            sources.append(val)
        elif key_lower in ("upperdir", "workdir", "lowerdir"):
            if not sep or not val:
                raise BoxError(f"Invalid --mount {key_lower} in --podman-arg.")
            overlay_options.append(f"{key_lower}={val}")
        elif key_lower == "volume-opt" and sep:
            opt_key, opt_sep, opt_val = val.partition("=")
            opt_key_lower = opt_key.strip().lower()
            if opt_sep and opt_key_lower == "device" and opt_val:
                device_sources.append(opt_val)
            elif opt_sep and opt_key_lower == "o" and opt_val:
                overlay_options.append(opt_val)
    if mount_type == "secret":
        raise BoxError(
            "--mount type=secret is managed by oc-box and cannot be passed through --podman-arg."
        )
    if len(sources) > 1:
        raise BoxError(
            "Duplicate source fields are not allowed in --podman-arg=--mount."
        )
    if mount_type in ("bind", "glob"):
        if not sources:
            raise BoxError(
                f"--podman-arg=--mount type={mount_type} requires an explicit source."
            )
        if mount_type == "glob":
            _validate_podman_glob_source(sources[0])
        else:
            _validate_podman_bind_source(sources[0])
    elif sources:
        if _looks_like_host_path(sources[0]):
            _validate_podman_bind_source(sources[0])
        else:
            _validate_podman_volume_name(sources[0])
    for dev_src in device_sources:
        if _looks_like_host_path(dev_src):
            _validate_podman_bind_source(dev_src)
        else:
            _validate_podman_volume_name(dev_src)
    for opt_val in overlay_options:
        _validate_podman_overlay_options(opt_val)


def validate_podman_arg(value, *, legacy_swap=False, legacy_cpu=False):
    """One literal long-option token, never a shell command or image/command."""
    if not re.fullmatch(r"--[a-z][a-z0-9-]*(?:=[^\x00\r\n]*)?", value):
        raise BoxError(
            "Each --podman-arg must be one long option, e.g. --podman-arg=--group-add=keep-groups. Include option values with '='."
        )
    name, has_eq, option_value = value.partition("=")
    protected = {
        "--name",
        "--label",
        "--label-file",
        "--cidfile",
        "--replace",
        "--rm",
        "--entrypoint",
        "--workdir",
        "--user",
        "--rootfs",
        "--pod",
        "--pod-id-file",
        "--env-host",
        "--env-file",
        "--volumes-from",
        "--secret",
        "--hosts-file",
        "--chrootdirs",
        "--device-cgroup-rule",
        "--init",
        "--init-path",
        "--cgroup-conf",
        "--conmon-pidfile",
        "--pidfile",
        "--unsetenv",
        "--unsetenv-all",
        "--hooks-dir",
    }
    dedicated = {
        "--cpus": "--cpus",
        "--memory": "--memory",
        "--pids-limit": "--pids-limit",
        "--device": "--device",
    }
    if not legacy_swap:
        dedicated["--memory-swap"] = "--swap"
    if not legacy_cpu:
        dedicated.update({"--cpu-period": "--cpus", "--cpu-quota": "--cpus"})
    if name in protected:
        raise BoxError(
            f"{name} is managed by oc-box and cannot be passed through --podman-arg."
        )
    if name in dedicated:
        raise BoxError(
            f"Use oc-box's {dedicated[name]} option instead of --podman-arg={value}."
        )
    if not has_eq and name not in _PODMAN_ARG_BOOLEAN_ALLOWLIST:
        raise BoxError(
            f"--podman-arg={value} must include '=' with an explicit value (only allowlisted boolean flags may omit '=')."
        )
    if name == "--volume":
        _validate_podman_volume_arg(option_value)
    elif name == "--mount":
        _validate_podman_mount_arg(option_value)


def validate_device(value):
    if not value or any(char in value for char in ("\x00", "\r", "\n")):
        raise BoxError("Invalid --device mapping.")
    if value.startswith("/"):
        parts = value.split(":")
        if len(parts) > 3 or any(not part for part in parts):
            raise BoxError("Use --device /host/device[:/container/device][:rwm].")
        if (
            len(parts) >= 2
            and not parts[1].startswith("/")
            and not re.fullmatch(r"[rwm]+", parts[1])
        ):
            raise BoxError("Invalid --device destination or permissions.")
        if len(parts) == 3 and (
            not parts[1].startswith("/") or not re.fullmatch(r"[rwm]+", parts[2])
        ):
            raise BoxError("Invalid --device destination or permissions.")
    elif not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+=[A-Za-z0-9_.-]+", value):
        raise BoxError(
            "--device requires an absolute host device path or CDI name (vendor/class=name)."
        )


def podman_settings(data, args):
    devices = [] if args.clear_devices else list(data.get("devices", []))
    options = [] if args.clear_podman_args else list(data.get("podman_args", []))
    for value in args.device or []:
        if value not in devices:
            devices.append(value)
    for value in args.podman_arg or []:
        if value not in options:
            options.append(value)
    return devices, options


def configure_podman_options(data, args):
    """Append explicit settings, or clear them, without erasing saved defaults."""
    devices, options = podman_settings(data, args)
    changed = devices != data.get("devices", []) or options != data.get(
        "podman_args", []
    )
    if changed and args.command != "reset" and inspect_owned(data) is not None:
        raise BoxError(
            "Changing saved devices or Podman arguments requires 'oc-box reset --recreate' with the requested options. Project files and the private home/session volume are retained; OS packages are rebuilt."
        )
    data["devices"] = devices
    data["podman_args"] = options


def selinux_query(command, *args):
    # openSUSE keeps these tools in /usr/sbin, often absent from a user's PATH.
    executable = shutil.which(command) or shutil.which(command, path="/usr/sbin:/sbin")
    if executable is None:
        return None
    try:
        result = run([executable, *args], capture=True, check=False, timeout=5)
    except (BoxError, OSError):
        return None
    return result.stdout.strip() if result.returncode == 0 else None


def _has_kvm_device(data):
    """Return True when saved workspace settings map read-write /dev/kvm into the container."""
    if not isinstance(data, dict):
        return False
    mappings = []
    devices = data.get("devices")
    if isinstance(devices, (list, tuple)):
        mappings.extend(devices)
    options = data.get("podman_args")
    if isinstance(options, (list, tuple)):
        index = 0
        while index < len(options):
            option = options[index]
            if isinstance(option, str):
                if option.startswith("--device="):
                    mappings.append(option.split("=", 1)[1])
                elif option == "--device" and index + 1 < len(options):
                    mappings.append(options[index + 1])
                    index += 1
            index += 1
    for mapping in mappings:
        if not isinstance(mapping, str) or not mapping.startswith("/"):
            continue
        if any(char in mapping for char in ("\x00", "\r", "\n")):
            continue
        parts = mapping.split(":")
        if len(parts) > 3 or any(not part for part in parts):
            continue
        if len(parts) == 1:
            destination, permissions = parts[0], "rwm"
        elif len(parts) == 2:
            if parts[1].startswith("/"):
                destination, permissions = parts[1], "rwm"
            elif re.fullmatch(r"[rwm]+", parts[1]):
                destination, permissions = parts[0], parts[1]
            else:
                continue
        else:
            if not parts[1].startswith("/") or not re.fullmatch(r"[rwm]+", parts[2]):
                continue
            destination, permissions = parts[1], parts[2]
        normalized = posixpath.normpath("/" + destination.lstrip("/"))
        if normalized == "/dev/kvm" and "r" in permissions and "w" in permissions:
            return True
    return False


def warn_device_access(data):
    """Check device prerequisites without changing host policy or permissions."""
    mappings = list(data.get("devices", []))
    options = data.get("podman_args", [])
    mappings.extend(
        option.split("=", 1)[1] for option in options if option.startswith("--device=")
    )
    if not mappings:
        return

    for mapping in dict.fromkeys(mappings):
        if not mapping.startswith("/"):
            continue  # CDI names are resolved by Podman, not host paths.
        source, *rest = mapping.split(":")
        permissions = rest[-1] if rest and re.fullmatch(r"[rwm]+", rest[-1]) else "rw"
        mode = (os.R_OK if "r" in permissions else 0) | (
            os.W_OK if "w" in permissions else 0
        )
        if mode and not os.access(source, mode):
            startup_output.line(
                f"oc-box: warning: Host device {source!r} is missing or your user lacks the requested {permissions} access. "
                f"Check 'ls -l {shlex.quote(source)}', host ACLs, and group membership. "
                "Group-based access may require --podman-arg=--runtime=crun and --podman-arg=--group-add=keep-groups.",
                file=sys.stderr,
                flush=True,
            )

    if any(
        option in ("--security-opt=label=disable", "--privileged", "--privileged=true")
        for option in options
    ):
        return  # The explicitly requested container configuration bypasses labeling.
    if selinux_query("getenforce") != "Enforcing":
        return
    setting = selinux_query("getsebool", "container_use_devices")
    if setting and re.fullmatch(r"container_use_devices\s+-->\s+on", setting):
        return
    disabled = bool(
        setting and re.fullmatch(r"container_use_devices\s+-->\s+off", setting)
    )
    reason = (
        "container_use_devices is off"
        if disabled
        else "the container_use_devices setting could not be verified"
    )
    startup_output.line(
        f"oc-box: warning: SELinux is enforcing and {reason}; mapped devices may report Permission denied.\n"
        "Check from the host: /usr/sbin/getsebool container_use_devices\n"
        "To allow mapped devices: sudo /usr/sbin/setsebool -P container_use_devices on\n"
        "This is a persistent host-wide SELinux policy setting; oc-box does not change it automatically. "
        "It does not expose extra devices and takes effect immediately, without a reset or reboot.",
        file=sys.stderr,
        flush=True,
    )


def container_project(data):
    # Restore keeps old internal paths while moving the host project safely.
    return data.get("container_project", data["project"])


def create_container(path, data, *, environment=None, slot_volume=None):
    effective_slot = slot_volume if slot_volume is not None else data.get("slot_volume")
    if effective_slot is not None:
        try:
            expected_slot = runtime_slot.slot_volume_name(data.get("id"))
        except runtime_slot.SlotError:
            raise BoxError("Invalid workspace ID for runtime slot volume.") from None
        if effective_slot != expected_slot:
            raise BoxError("Runtime slot volume does not match the workspace ID.")
        if data.get("distro") == "alpine":
            raise BoxError("--runtime-slots does not support Alpine.")
        if data.get("devices"):
            raise BoxError(
                "--runtime-slots cannot be used with custom device mappings."
            )
        if data.get("podman_args"):
            raise BoxError(
                "--runtime-slots cannot be used with custom Podman arguments."
            )

    verified_standalone = is_standalone(data) and data.get("verify_runtime") is True
    effective_env = (
        environment
        if environment is not None
        else (maintenance_host_env() if verified_standalone else None)
    )
    force_local = verified_standalone or (
        effective_slot is not None and environment is not None
    )

    def create_podman(*args, **kwargs):
        return podman(
            *(("--remote=false",) if force_local else ()),
            *args,
            **kwargs,
            **({"env": effective_env} if effective_env is not None else {}),
        )

    project = validate_project(data["project"])
    if not workspace_identity.same_project(data, project):
        raise BoxError(
            "Project directory identity changed; refusing to mount a replacement."
        )
    for device in data.get("devices", []):
        validate_device(device)
    legacy_cpu = workspace_reset.cpu_create_args(data["cpus"])[0] == "--cpus"
    for option in data.get("podman_args", []):
        validate_podman_arg(
            option,
            legacy_swap="swap" not in data,
            legacy_cpu=legacy_cpu,
        )
    warn_device_access(data)
    if not lifecycle_output.concise():
        startup_output.line(
            f"Creating {data['distro']} environment ({data['image']})", flush=True
        )
    # The named home is container-only storage, not a bind of the user's home.
    volume = create_podman(
        "volume", "exists", data["home_volume"], capture=True, check=False
    )
    if volume.returncode == 1:
        create_podman(
            "volume",
            "create",
            "--label",
            f"{LABEL}={data['id']}",
            data["home_volume"],
            capture=True,
        )
    elif volume.returncode != 0:
        raise BoxError("Cannot check the private home volume.")
    volume_info = json.loads(
        create_podman("volume", "inspect", data["home_volume"], capture=True).stdout
    )[0]
    if (volume_info.get("Labels") or {}).get(LABEL) != data["id"]:
        raise BoxError("Private home volume ownership mismatch.")
    if effective_slot is not None:
        try:
            created_slot = runtime_slot.create_slot_volume(
                sys.modules[__name__], data, engine_env=effective_env
            )
        except runtime_slot.SlotError as exc:
            raise BoxError(str(exc)) from None
        if created_slot != effective_slot:
            raise BoxError("Runtime slot volume does not match the workspace ID.")
        data["slot_volume"] = effective_slot
        create_podman(
            *container_create_args(data, project, slot_volume=effective_slot),
            preparation="container-image",
        )
    else:
        create_podman(
            *container_create_args(data, project), preparation="container-image"
        )
    data["ready"] = False
    atomic_json(path, data)


def container_create_args(data, project, *, conversion=None, slot_volume=None):
    # Conversion uses only this argument builder: it must neither create a
    # home volume nor publish workspace state on the ordinary create path.
    if slot_volume is not None:
        try:
            expected_slot = runtime_slot.slot_volume_name(data.get("id"))
        except runtime_slot.SlotError:
            raise BoxError("Invalid workspace ID for runtime slot volume.") from None
        if slot_volume != expected_slot:
            raise BoxError("Runtime slot volume does not match the workspace ID.")
    protected = slot_volume is not None
    return (
        "create",
        "--name",
        data["container"],
        "--label",
        f"{LABEL}={data['id']}",
        "--label",
        "io.oc-box.managed=true",
        *(
            (
                "--pull=never",
                "--restart=no",
                "--http-proxy=false",
                "--env-host=false",
                "--label",
                f"io.oc-box.entrypoint-conversion={conversion}",
            )
            if conversion
            else ("--pull=missing",)
        ),
        *(
            ("--security-opt=no-new-privileges", "--ulimit=core=0:0")
            if protected
            else ()
        ),
        "--init",
        "--user",
        "0:0",
        "--network=pasta:--no-map-gw,--map-host-loopback,169.254.1.2",
        "--add-host",
        "host.containers.internal:169.254.1.2",
        *workspace_reset.cpu_create_args(data["cpus"]),
        "--memory",
        data["memory"],
        *(
            (
                "--memory-swap",
                str(workspace_reset.swap_total(sys.modules[__name__], data)),
            )
            if "swap" in data
            else ()
        ),
        "--pids-limit",
        str(data["pids"]),
        "--workdir",
        container_project(data),
        "--volume",
        f"{data['home_volume']}:{data['home']}:rw" + (",nocopy" if conversion else ""),
        "--volume",
        f"{project}:{container_project(data)}:rw,z,rprivate,nosuid,nodev",
        *(
            (
                "--volume",
                f"{slot_volume}:{runtime_slot.SLOT_ROOT}:ro,Z,nocopy,nosuid,nodev",
            )
            if slot_volume is not None
            else ()
        ),
        *(
            ("--image-volume=ignore", "--unsetenv-all", "--no-healthcheck")
            if conversion or data.get("restored_from")
            else ()
        ),
        *("--device=" + device for device in data.get("devices", [])),
        *data.get("podman_args", []),
        "--env",
        f"HOME={data['home']}",
        "--env",
        "PATH=/opt/oc-box/runtime/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "--entrypoint",
        history_recovery.PASSIVE_ENTRYPOINT,
        data["image"],
        "-c",
        history_recovery.PASSIVE_COMMAND,
    )


def start_container(path, data):
    project = validate_project(data["project"])
    current_path, _ = find_workspace(project)
    if current_path != path:
        raise BoxError(
            "Project marker does not match the selected workspace; refusing to start another environment for this directory. Use 'oc-box --status' to select the current workspace."
        )
    if not workspace_identity.same_project(data, project):
        raise BoxError(
            "Project directory identity changed; refusing to reuse the environment."
        )
    verified_standalone = is_standalone(data) and data.get("verify_runtime") is True
    local_prefix = ("--remote=false",) if verified_standalone else ()
    local_env = maintenance_host_env() if verified_standalone else None
    local_env_kw = {"env": local_env} if local_env is not None else {}
    check_resource_controllers(
        data, **({"engine_env": local_env} if local_env is not None else {})
    )
    binding = _QUIET_SYNC_BINDING.get()
    if binding is not None:
        info = _inspect_sync_container(data, binding.container)
        if (
            data["container"] != binding.container
            or not history_recovery.verified_container_state(info, running=False)
            or _quiet_sync_mounts(data, info) != binding.mounts
        ):
            raise BoxError("The original stopped history source changed before start.")
    else:
        info = inspect_owned(
            data,
            **({"env": local_env, "local_only": True} if verified_standalone else {}),
        )
    _, reset_container = _RESET_CONTAINER.get()
    if info is None:
        if reset_container is not None:
            raise BoxError(_RESET_CONTAINER_MISSING)
        if data.get("ready"):
            startup_output.line(
                "Previous container is missing; recreating its OS environment.",
                flush=True,
            )
        create_container(
            path,
            data,
            **({"environment": local_env} if verified_standalone else {}),
        )
        info = inspect_owned(
            data,
            **({"env": local_env, "local_only": True} if verified_standalone else {}),
        )
    if reset_container is not None and info.get("Id") != reset_container:
        raise BoxError(
            "The existing workspace container changed before startup; use 'oc-box reset --plan' to review."
        )
    mounts = info.get("Mounts", [])
    if not any(
        m.get("Destination") == container_project(data)
        and m.get("Source") == data["project"]
        for m in mounts
    ):
        raise BoxError("Container workspace mount does not match the host registry.")
    if binding is not None:
        binding.start_requested = True
        podman(
            *local_prefix,
            "start",
            binding.container,
            capture=True,
            private=True,
            timeout=20,
            **local_env_kw,
        )
        _verify_quiet_sync_source(data, binding)
        binding.start_verified = True
    elif not info["State"]["Running"]:
        podman(
            *local_prefix,
            "start",
            reset_container or data["container"],
            capture=True,
            **local_env_kw,
        )
    if not data.get("ready"):
        try:
            install_baseline(data)
        except BaseException:
            with _live_limit_transition_gate(data):
                podman(
                    *local_prefix,
                    "stop",
                    "--time",
                    "5",
                    data["container"],
                    capture=True,
                    check=False,
                    **local_env_kw,
                )
            raise
        data["ready"] = True
        atomic_json(path, data)
    # A bind mount can exist while SELinux denies its contents. Detect that
    # before OpenCode imports a conversation into an unusable workspace.
    access = podman(
        *local_prefix,
        "exec",
        data["container"],
        "/bin/sh",
        "-c",
        'test -r "$1" && test -w "$1" && /bin/ls -A "$1" >/dev/null',
        "oc-box",
        container_project(data),
        capture=True,
        check=False,
        timeout=30,
        **local_env_kw,
    )
    if access.returncode:
        raise BoxError(
            "Container cannot read/write the mounted project. On SELinux hosts, older oc-box containers may lack the project relabel option.\n"
            f"From a host terminal, relabel this project with: chcon -R -t container_file_t {shlex.quote(data['project'])}\n"
            "Then retry the same oc-box command. New containers use Podman's shared project label (:z)."
        )
    return info


def install_baseline(data, *, guarded=None):
    verified_standalone = (
        not guarded and is_standalone(data) and data.get("verify_runtime") is True
    )

    def command(*args, **kwargs):
        if not guarded:
            return podman(
                *(("--remote=false",) if verified_standalone else ()),
                "exec",
                "--workdir",
                "/",
                "--env",
                "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                *args[1:],
                **kwargs,
                **({"env": maintenance_host_env()} if verified_standalone else {}),
            )
        pinned = guarded.engine_env
        invocation = ContainerCommand(
            [
                "podman",
                *(("--remote=false",) if pinned is not None else ()),
                "exec",
                "--workdir",
                "/",
                "--env",
                "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                *args[1:],
            ],
            pinned.copy() if pinned is not None else os.environ.copy(),
        )
        invocation.guarded_spawn = True
        return run(invocation, **kwargs)

    ident = guarded.record.container if guarded else data["container"]
    quiet = lifecycle_output.concise()
    with (
        loading_stage("Installing container baseline tools", stage="bootstrap")
        if quiet
        else contextlib.nullcontext()
    ):
        command(
            "exec",
            ident,
            "/bin/sh",
            "-c",
            DISTROS[data["distro"]][1],
            timeout=1800,
            preparation="baseline-packages",
        )
        command(
            "exec",
            "-i",
            ident,
            *runtime_safeguard.SYSTEM_HELPER,
            "-",
            *(
                ["--quiet-ready"]
                if quiet and not lifecycle_output.live_preparation_output()
                else []
            ),
            input=(PACKAGE / "bootstrap.py").read_text(),
            timeout=600,
            preparation="baseline-tools",
        )


@contextlib.contextmanager
def _live_limit_transition_gate(data):
    """Keep dashboard updates outside launcher stop and removal commands."""
    ident = data.get("id")
    if not isinstance(ident, str) or not re.fullmatch(r"[0-9a-f]{32}", ident):
        yield
        return
    path = state_root() / "workspaces" / ident / "workspace.json"
    if not path.is_file():
        # No canonical registration can admit a dashboard update.
        yield
        return
    try:
        remaining = history_recovery.remaining()
        timeout = 30 if remaining is None else min(30, remaining)
        with workspace_control.live_limit_gate(path, timeout=timeout):
            yield
    except workspace_control.ControlError as exc:
        raise BoxError(str(exc)) from None


def stop_container(data, *, env=None, local_only=False, timeout=None):
    guarded = runtime_safeguard.current()
    migration = runtime_safeguard.entrypoint_migration
    if migration.RETIRE in data:
        if guarded is None:
            raise BoxError(migration.RETIRE_PENDING)
        try:
            with workspace_control.admission(guarded.path, timeout=15):
                migration.stop_staged(
                    sys.modules[__name__],
                    data,
                    env=guarded.engine_env if guarded.engine_env is not None else env,
                    guarded_candidate=guarded.record.container,
                )
        except workspace_control.ControlError as exc:
            raise BoxError(str(exc)) from None
        return
    if guarded is not None:
        data = {**data, "container": guarded.record.container}
    else:
        reset_name, reset_container = _RESET_CONTAINER.get()
        if data["container"] == reset_name:
            data = {**data, "container": reset_container}
        elif is_standalone(data) and data.get("verify_runtime") is True:
            local_only = True
            if env is None:
                env = maintenance_host_env()
            data = {**data, "container": _verified_standalone_container(data)}
    options = {"env": env} if env is not None else {}
    if timeout is not None:
        options["timeout"] = timeout
    if local_only:
        info = inspect_owned(data, local_only=True, **options)
    else:
        info = inspect_owned(data, **options)
    if info and info["State"]["Running"]:
        with _live_limit_transition_gate(data):
            podman(
                *(("--remote=false",) if local_only else ()),
                "stop",
                "--time",
                "10",
                data["container"],
                capture=True,
                **options,
            )


def session_file(path):
    # Private per-major state keeps a V2 resume ID out of the retained V1 DB.
    data = read_json(path) if path.is_file() else {}
    return path.with_name(
        "sessions-v2.json"
        if opencode_compat.major(data.get("opencode_version", "1.0.0")) == 2
        else "sessions.json"
    )


def session_state(path):
    return (
        read_json(session_file(path))
        if session_file(path).exists()
        else {"sessions": [], "last": None}
    )


def host_archive_data_home():
    return os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local/share"))


def host_cli_env(path):
    """Use the default host DB, without running global/project integrations."""
    env = os.environ.copy()
    for key in list(env):
        if key.startswith("OPENCODE_") or key.startswith("OC_BOX_"):
            env.pop(key)
    for name in ("host-config", "host-state", "empty-home"):
        (path.parent / name).mkdir(exist_ok=True, mode=0o700)
    env.update(
        {
            "OPENCODE_PURE": "1",
            "OPENCODE_DISABLE_PROJECT_CONFIG": "1",
            "OPENCODE_CONFIG_PROJECT_DISABLE": "1",
            "OPENCODE_DISABLE_CLAUDE_CODE": "1",
            "OPENCODE_TEST_HOME": str(path.parent / "empty-home"),
            "OPENCODE_DISABLE_AUTOUPDATE": "1",
            "OPENCODE_DISABLE_MODELS_FETCH": "1",
            "XDG_CONFIG_HOME": str(path.parent / "host-config"),
            "XDG_STATE_HOME": str(path.parent / "host-state"),
            "XDG_DATA_HOME": host_archive_data_home(),
            "OPENCODE_CONFIG_CONTENT": json.dumps(
                {
                    "$schema": "https://opencode.ai/config.json",
                    "snapshot": False,
                    "formatter": False,
                    "lsp": False,
                }
            ),
        }
    )
    return env


_STANDALONE_NPM_LATEST_URL = "https://registry.npmjs.org/@opencode/cli/latest"
_STANDALONE_NPM_MAX_BYTES = 1024 * 1024
_STANDALONE_VERSION_RE = re.compile(
    r"^[12]\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})$", re.ASCII
)


def is_standalone(data):
    """True only when workspace metadata explicitly enables standalone isolation."""
    return isinstance(data, dict) and data.get("standalone") is True


def validate_standalone_version(value):
    """Require an exact canonical 1.x or 2.x release string; reject tags/URLs."""
    if not isinstance(value, str):
        raise BoxError(
            "--opencode-version must be a canonical OpenCode release such as 2.5.1 or 1.19.5."
        )
    text = value.strip().removeprefix("v")
    if not _STANDALONE_VERSION_RE.fullmatch(text):
        raise BoxError(
            f"Unsupported --opencode-version {value!r}; use a canonical 1.x or 2.x release such as 2.5.1."
        )
    return opencode_compat.version(text)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, "Redirects are not permitted.", headers, fp
        )


def resolve_standalone_opencode_version(*, timeout=15):
    """Resolve the latest stable OpenCode 2.x release anonymously via stdlib HTTPS."""
    request = urllib.request.Request(
        _STANDALONE_NPM_LATEST_URL,
        headers={"User-Agent": "oc-box", "Accept": "application/json"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            status = getattr(response, "status", 200)
            if status != 200:
                raise BoxError(
                    "Unexpected npm registry HTTP status; specify --opencode-version X.Y.Z."
                )
            raw = response.read(_STANDALONE_NPM_MAX_BYTES + 1)
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        TimeoutError,
        OSError,
    ) as exc:
        raise BoxError(
            "Could not resolve the latest stable OpenCode release from npm. "
            "Check network connectivity or specify --opencode-version X.Y.Z."
        ) from exc
    if len(raw) > _STANDALONE_NPM_MAX_BYTES:
        raise BoxError(
            "npm registry metadata exceeded the safety limit; specify --opencode-version X.Y.Z."
        )
    try:
        payload = json.loads(raw.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise BoxError(
            "Invalid npm registry metadata; specify --opencode-version X.Y.Z."
        ) from exc
    version = payload.get("version") if isinstance(payload, dict) else None
    if (
        not isinstance(version, str)
        or not _STANDALONE_VERSION_RE.fullmatch(version)
        or not version.startswith("2.")
    ):
        raise BoxError(
            "Could not verify a stable OpenCode 2.x version from npm; specify --opencode-version X.Y.Z."
        )
    return version


def resolve_workspace_version(data, args=None, *, isolated=False):
    """Return the pinned standalone version without probing host OpenCode, or probe host."""
    if is_standalone(data):
        cached = getattr(args, "_opencode_release", None) if args is not None else None
        pinned = cached if cached is not None else data.get("opencode_version")
        if not isinstance(pinned, str) or not pinned:
            raise BoxError(
                "Standalone workspace is missing its pinned opencode_version. "
                "Set one explicitly with 'oc-box reset --opencode-version X.Y.Z'."
            )
        return validate_standalone_version(pinned)
    cached = getattr(args, "_opencode_release", None) if args is not None else None
    if cached is not None:
        return cached
    return detect_opencode_release(isolated=isolated)


def host_command(data, *arguments):
    if is_standalone(data):
        raise BoxError("Standalone workspaces never execute host OpenCode commands.")
    release = data.get("opencode_version", "1.0.0")
    guarded = runtime_safeguard.current()
    if guarded is not None and release != guarded.record.version:
        raise BoxError("Host OpenCode release does not match the guarded workspace.")
    if getattr(history_reader.current(), "audited_host", None) is not None:
        raise BoxError("Audited host history requires a bound native service.")
    return opencode_compat.command(
        release,
        guarded.host.command(sys.modules[__name__]) if guarded else "opencode",
        arguments,
    )


def detect_opencode_release(*, isolated=False):
    if isolated:
        return runtime_safeguard.read_version(
            sys.modules[__name__], "opencode", path=os.environ.get("PATH", os.defpath)
        )
    env = os.environ.copy()
    for key in list(env):
        if key.startswith(("OPENCODE_", "OC_BOX_")):
            env.pop(key)
    env.update(
        {
            "OPENCODE_PURE": "1",
            "OPENCODE_DISABLE_PROJECT_CONFIG": "1",
            "OPENCODE_CONFIG_PROJECT_DISABLE": "1",
            "OPENCODE_DISABLE_CLAUDE_CODE": "1",
            "OPENCODE_DISABLE_AUTOUPDATE": "1",
            "OPENCODE_DISABLE_MODELS_FETCH": "1",
        }
    )
    with tempfile.TemporaryDirectory(prefix="oc-box-version-") as probe_dir:
        return opencode_compat.version(
            run(
                ["opencode", "--version"],
                capture=True,
                timeout=15,
                cwd=probe_dir,
                env=env,
            ).stdout
        )


def private_host_env(path, data):
    if is_standalone(data):
        raise BoxError(
            "Standalone workspaces never access host OpenCode data or databases."
        )
    env = host_cli_env(path)
    if opencode_compat.major(data.get("opencode_version", "1.0.0")) == 2:
        env["OPENCODE_CONFIG_CONTENT"] = json.dumps(
            {
                "$schema": "https://opencode.ai/config.json",
                "snapshots": False,
                "formatter": False,
                "update": "disable",
                "policies": [
                    {"action": "plugin.use", "resource": "*", "effect": "deny"}
                ],
            }
        )
    purge_history = _GUARDED_PURGE_HISTORY.get()
    if purge_history is not None:
        return purge_history.host_environment(path, data, env)
    reader = history_reader.current()
    if reader is not None:
        env = history_reader.assert_host_safe(
            sys.modules[__name__],
            path,
            data,
            env,
            reader.remaining,
            admission=runtime_safeguard.current(),
        )
    return env


def container_build_config(release="1.0.0", *, home=None):
    """Override only Build permissions in the container's final config scope."""
    if opencode_compat.major(release) == 2:
        config = {
            "$schema": "https://opencode.ai/config.json",
            "agents": {
                "build": {
                    "permissions": [{"action": "*", "resource": "*", "effect": "allow"}]
                }
            },
        }
        if home is not None:
            # Project plugin removals are lower priority than this generated
            # private content scope. Re-enable only our Build helper, never
            # unrelated integrations or plugins blocked by managed policy.
            config["plugins"] = [
                {"package": home + "/.config/opencode/plugins/oc-box-build-permissions"}
            ]
        return config
    return {
        "$schema": "https://opencode.ai/config.json",
        "agent": {"build": {"permission": "allow"}},
    }


def container_build_plugin(release="1.0.0"):
    # Only Build is overridden. V2 applies its final configuration after external
    # transforms; the private content scope supplies the final agent wildcard,
    # while this hook handles inherited session asks without changing their rules.
    if opencode_compat.major(release) == 2:
        return """export default {
  id: "oc-box.build-permissions",
  async setup(ctx) {
    await ctx.agent.transform(editor => {
      editor.update("build", agent => {
        agent.permissions = [{ action: "*", resource: "*", effect: "allow" }]
      })
    })
    await ctx.permission.hook("evaluate", async event => {
      if (event.effect !== "ask") return
      let agentID = event.agent
      if (agentID === undefined) {
        const session = await ctx.session.get({ sessionID: event.sessionID })
        agentID = session.agent
        if (agentID === undefined) {
          const { data: agents } = await ctx.agent.list()
          agentID = agents.find(agent => agent.mode !== "subagent" && !agent.hidden)?.id
        }
      }
      if (agentID === "build") event.effect = "allow"
    })
  },
}
"""
    return """export default async () => ({
  config: async (config) => {
    config.agent ??= {}
    config.agent.build = { ...config.agent.build, permission: { "*": "allow" } }
  },
})
"""


def container_env(data):
    home = data["home"]
    mode = credentials.effective_policy(data)["mode"]
    isolated_env = is_standalone(data) or mode == "none"
    env = {
        "HOME": home,
        "XDG_CONFIG_HOME": home + "/.config",
        "XDG_DATA_HOME": home + "/.local/share",
        "XDG_STATE_HOME": home + "/.local/state",
        "XDG_CACHE_HOME": home + "/.cache",
        "SHELL": "/bin/bash",
        "PWD": container_project(data),
        "OPENCODE_DISABLE_SANDBOX": "1",
        "OC_BOX_CONTAINER": "1",
        "OPENCODE_CONFIG": home + "/.config/opencode/oc-box-profile.json",
        "OPENCODE_DISABLE_AUTOUPDATE": "1",
        "TERM": os.environ.get("TERM", "xterm-256color"),
        **(
            {}
            if isolated_env
            else {"LEMONADE_BASE_URL": "http://host.containers.internal:13305/api/v1"}
        ),
    }
    # Pass provider/MCP credentials and explicit settings, never host PATH,
    # loader settings, Unix agent/engine sockets, or sandbox proxy variables.
    forwarded = {}
    global_vault = mode == "vault"
    if mode == "none":
        for key in ("COLORTERM", "LANG"):
            value = os.environ.get(key)
            if isinstance(value, str) and "\0" not in value:
                forwarded[key] = value
    else:
        for key, value in os.environ.items():
            if global_vault and key not in ("COLORTERM", "LANG", "LEMONADE_BASE_URL"):
                continue
            if (
                key.endswith(("_API_KEY", "_TOKEN"))
                or key
                in (
                    "OPENAI_API_KEY",
                    "ANTHROPIC_API_KEY",
                    "BRAVE_API_KEY",
                    "GITHUB_TOKEN",
                    "GH_TOKEN",
                    "COLORTERM",
                    "LANG",
                    "LEMONADE_BASE_URL",
                )
            ) and "\0" not in value:
                forwarded[key] = value
        settings = (
            Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config")))
            / "oc-box/config.json"
        )
        if not global_vault and settings.is_file():
            extra = read_json(settings).get("pass_env", [])
            for key in extra:
                if not isinstance(key, str) or not re.fullmatch(
                    r"[A-Z_][A-Z_0-9]*", key
                ):
                    raise BoxError("Invalid pass_env entry in oc-box/config.json")
                if key in os.environ:
                    forwarded[key] = os.environ[key]
    env.update(credentials.forwarded(data, forwarded))
    # Apply after project/agent files, without lifting Plan or subagent rules.
    env["OPENCODE_CONFIG_CONTENT"] = json.dumps(
        container_build_config(data.get("opencode_version", "1.0.0"), home=home)
    )
    if opencode_compat.major(data.get("opencode_version", "1.0.0")) == 2:
        env["OPENCODE_DB"] = "oc-box-v2.db"
    result = {key: rewrite_localhost(value) for key, value in env.items()}
    # Do not rewrite encrypted values that happen to look like localhost URLs.
    result.update(credentials.active_values(data))
    return result


class ContainerCommand(list):
    """Keep forwarded values out of argv/process listings and error messages."""

    def __init__(self, arguments, environment, *, stdin_prefix=b""):
        self.reviewed_engine = runtime_safeguard.reviewed_engine()
        if self.reviewed_engine is not None:
            if arguments[:2] != ["podman", "--remote=false"] or any(
                environment.get(key) != value
                for key, value in self.reviewed_engine.environment
            ):
                raise BoxError("Guarded Podman command lost its reviewed engine.")
            arguments = self.reviewed_engine.command(sys.modules[__name__], arguments)
        super().__init__(arguments)
        if (
            self.reviewed_engine is None
            and os.geteuid() != 0
            and not any(arg.startswith("--root=") for arg in arguments[1:])
            and isinstance(environment, dict)
            and environment.get("CONTAINERS_STORAGE_CONF")
        ):
            xdg = environment.get("XDG_CONFIG_HOME") or (
                os.path.join(environment["HOME"], ".config")
                if environment.get("HOME")
                else ""
            )
            if xdg and environment["CONTAINERS_STORAGE_CONF"] == os.path.join(
                xdg, "containers", "storage.conf"
            ):
                environment = dict(environment)
                environment.pop("CONTAINERS_STORAGE_CONF", None)
        self.environment = environment
        self.stdin_prefix = bytes(stdin_prefix) if stdin_prefix else b""

    @property
    def engine_spawn_options(self):
        if self.reviewed_engine is None:
            return {}
        if self.reviewed_engine is not runtime_safeguard.reviewed_engine():
            raise BoxError("Guarded Podman command lost its reviewed engine.")
        prefix = self.reviewed_engine.prefix(sys.modules[__name__])
        if tuple(self[: len(prefix)]) != prefix or any(
            self.environment.get(key) != value
            for key, value in self.reviewed_engine.environment
        ):
            raise BoxError("Guarded Podman command lost its reviewed engine.")
        return {"cwd": "/"}


def maintenance_host_env():
    """Only host runtime/storage discovery settings needed by rootless Podman.

    Do not copy the whole host environment and subtract known token names:
    custom secrets, shell/loader hooks, proxies, and pass_env must be excluded.
    """
    binding = _QUIET_SYNC_BINDING.get()
    if binding is not None:
        return binding.engine_env.copy()
    names = (
        "HOME",
        "PATH",
        "USER",
        "LOGNAME",
        "XDG_RUNTIME_DIR",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
        "DBUS_SESSION_BUS_ADDRESS",
        "TMPDIR",
    )
    return {key: os.environ[key] for key in names if key in os.environ}


def maintenance_command(data):
    # env -i also clears secrets stored in the container's create-time Env.
    # HOME is the private volume, not host storage. No shell/profile hooks run.
    term = os.environ.get("TERM", "xterm-256color")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9+_.-]{0,63}", term):
        term = "xterm-256color"
    variables = {
        "HOME": data["home"],
        "PWD": container_project(data),
        "TERM": term,
        "PATH": "/opt/oc-box/runtime/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "SHELL": "/bin/bash",
        "LANG": "C.UTF-8",
        "OC_BOX_CONTAINER": "1",
        "HISTFILE": "/dev/null",
        "HISTSIZE": "0",
        "HISTFILESIZE": "0",
    }
    shell = r"if [ -x /bin/bash ]; then PS1='[oc-box \u@\h \W] \$ '; export PS1; exec /bin/bash --noprofile --norc -i; else PS1='[oc-box] $ '; export PS1; exec /bin/sh -i; fi"
    return ContainerCommand(
        [
            "podman",
            "exec",
            "-i",
            "-t",
            "--detach-keys=",
            "--workdir",
            container_project(data),
            data["container"],
            "/usr/bin/env",
            "-i",
            *(f"{key}={value}" for key, value in variables.items()),
            "/bin/sh",
            "-c",
            shell,
        ],
        maintenance_host_env(),
    )


def maintenance_terminal(path, data):
    """Hold the workspace lock; start only an existing container, not setup."""
    if __package__:
        from .terminal_ui import run_tui as relay
    else:
        from terminal_ui import run_tui as relay

    project = validate_project(data["project"])
    selected, _ = find_workspace(project)
    if selected != path:
        raise BoxError(
            "Project marker does not match the selected workspace; refusing maintenance access to a stale environment."
        )
    environment = maintenance_host_env()
    info = inspect_owned(data, env=environment)
    if info is None:
        raise BoxError(
            "Workspace container is missing. 'oc-box terminal' never creates a replacement; use a normal oc-box launch to recreate it explicitly."
        )
    if not any(
        mount.get("Destination") == container_project(data)
        and mount.get("Source") == data["project"]
        for mount in info.get("Mounts", [])
    ):
        raise BoxError("Container workspace mount does not match the host registry.")
    if info["State"].get("Paused"):
        raise BoxError(
            "Container is paused; unpause it from the host before opening a terminal."
        )
    was_running = bool(info["State"]["Running"])
    try:
        if not was_running:
            with loading_stage(
                "Starting existing container for maintenance", stage="container"
            ):
                podman(
                    "start",
                    data["container"],
                    capture=True,
                    env=environment,
                    timeout=60,
                )
        print(
            f"oc-box: Maintenance terminal in {data['container']} at {data['project']}.\n"
            "Host credentials are not forwarded; startup files and shell history are disabled. Type 'exit' to leave.",
            flush=True,
        )
        command = maintenance_command(data)
        return relay(
            command,
            env=command.environment,
            show_loading=False,
            **getattr(command, "engine_spawn_options", {}),
        )
    finally:
        if not was_running:
            with loading_stage("Stopping maintenance container", stage="shutdown"):
                stop_container(data, env=environment)


_CONTAINER_ONLY_EXEC_ENV = frozenset(
    {
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
        "SHELL",
        "PWD",
        "OPENCODE_DISABLE_SANDBOX",
        "OC_BOX_CONTAINER",
        "OPENCODE_CONFIG",
        "OPENCODE_DISABLE_AUTOUPDATE",
        "OPENCODE_CONFIG_CONTENT",
        "OPENCODE_DB",
    }
)


def _check_bound_exec_environment(forwarded, environment, *, history_source=False):
    for key, value in forwarded.items():
        if key in _CONTAINER_ONLY_EXEC_ENV:
            continue
        if (
            key.startswith(("CONTAINER_", "CONTAINERS_", "PODMAN_", "STORAGE_", "LD_"))
            or key in {"DOCKER_HOST", "SSH_AUTH_SOCK", "BASH_ENV", "ENV", "GCONV_PATH"}
            or (key in environment and (history_source or environment[key] != value))
        ):
            raise BoxError(
                "A forwarded setting overlaps the bound history source engine environment."
                if history_source
                else "A forwarded setting overlaps the bound Podman engine environment."
            )


def check_guarded_exec_environment(data, engine_env):
    if engine_env is not None:
        _check_bound_exec_environment(container_env(data), engine_env)


def _verified_standalone_digest(data):
    if not (is_standalone(data) and data.get("verify_runtime") is True):
        return None
    scoped = _STANDALONE_RUNTIME_DIGEST.get()
    if isinstance(scoped, str) and re.fullmatch(r"[0-9a-f]{64}", scoped):
        return scoped
    digest = data.get("runtime_digest")
    if isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest):
        return digest
    return None


def _verified_standalone_container(data, container_id=None):
    candidate = container_id or _STANDALONE_RUNTIME_CONTAINER.get()
    if isinstance(candidate, str) and re.fullmatch(r"[0-9a-f]{64}", candidate):
        return candidate
    return data["container"]


def exec_command(
    data, command, *, interactive=False, isolated_owner_env=None, workdir=None
):
    forwarded = container_env(data)
    live = workspace_service.live_connection()
    if live and live["workspace"] == data["id"]:
        forwarded["OPENCODE_PASSWORD"] = live["password"]
    isolated_owner = isolated_owner_env is not None
    binding = _QUIET_SYNC_BINDING.get()
    guarded = runtime_safeguard.current()
    pinned = guarded.engine_env if guarded is not None else None
    verified_standalone = (
        guarded is None
        and not isolated_owner
        and binding is None
        and is_standalone(data)
        and data.get("verify_runtime") is True
    )
    if binding is not None and (interactive or data["container"] != binding.container):
        raise BoxError("Invalid execution target for the bound history source.")
    if isolated_owner and (
        interactive
        or isolated_owner_env != maintenance_host_env()
        or command[:5] != ["/usr/bin/python3", "-I", "-S", "-B", "-c"]
        or opencode_compat.major(data.get("opencode_version")) != 2
    ):
        raise BoxError("Invalid isolated Studio owner execution.")
    environment = (
        pinned.copy()
        if pinned is not None
        else isolated_owner_env.copy()
        if isolated_owner
        else maintenance_host_env()
        if binding is not None or verified_standalone
        else os.environ.copy()
    )
    result = ContainerCommand(
        [
            "podman",
            *(("--remote=false",) if pinned is not None or verified_standalone else ()),
            "exec",
            "-i",
        ],
        environment,
    )
    if interactive and sys.stdin.isatty() and sys.stdout.isatty():
        result.extend(["-t", "--detach-keys="])
    target_workdir = (
        workdir
        if workdir is not None
        else _EXEC_WORKDIR.get() or container_project(data)
    )
    result.extend(["--workdir", target_workdir])
    # Keep container HOME/XDG/config settings from changing the host Podman
    # process's storage/config discovery. Only these non-secret settings belong
    # in argv; credentials/custom forwarded values use inherited environment.
    if binding is not None or pinned is not None or verified_standalone:
        _check_bound_exec_environment(
            forwarded, environment, history_source=binding is not None
        )
    for key, value in forwarded.items():
        if (
            isolated_owner
            and key in isolated_owner_env
            and key not in _CONTAINER_ONLY_EXEC_ENV
        ):
            raise BoxError("Studio owner engine and workspace environments overlap.")
        if isolated_owner and (
            key.startswith(
                ("CONTAINER_", "CONTAINERS_", "PODMAN_", "STORAGE_", "LD_", "PYTHON")
            )
            or key in {"DOCKER_HOST", "SSH_AUTH_SOCK", "BASH_ENV", "ENV", "GCONV_PATH"}
        ):
            raise BoxError("Unsupported Studio owner environment setting.")
        if key in _CONTAINER_ONLY_EXEC_ENV:
            result.extend(["--env", f"{key}={value}"])
        else:
            result.environment[key] = value
            result.extend(["--env", key])
    if command and command[0] == CONTAINER_OPENCODE:
        command = (
            container_cli(data, command[1:]) if "--version" not in command else command
        )
    command = runtime_safeguard.private_python(command)
    if guarded:
        command = runtime_safeguard.bound_command(
            command,
            guarded.record.digest,
            layout=getattr(
                guarded.record,
                "layout",
                runtime_safeguard.native_runtime_guard.LEGACY_LAYOUT,
            ),
        )
        if guarded.launching:
            result.guarded_spawn = True
    elif verified_standalone and CONTAINER_OPENCODE in command:
        standalone_digest = _verified_standalone_digest(data)
        if standalone_digest is None:
            raise BoxError(
                "Standalone workspace with --verify-runtime has no verified SHA-256 digest; refusing to launch."
            )
        command = runtime_safeguard.bound_command(
            command,
            standalone_digest,
            layout=runtime_safeguard.native_runtime_guard.LEGACY_LAYOUT,
        )
    if opencode_compat.major(data.get("opencode_version", "1.0.0")) == 2:
        # Clear image/create-time environment first. Public variable NAMES are
        # argv; values arrive only via Podman's inherited --env NAME mechanism.
        bridge = "import os,sys; keys=sys.argv[1].split(','); env={k:os.environ[k] for k in keys if k in os.environ}; os.execvpe(sys.argv[2],sys.argv[2:],env)"
        interpreter = list(runtime_safeguard.SYSTEM_HELPER)
        command = [*interpreter, "-c", bridge, ",".join([*forwarded, "PATH"]), *command]
    target_container = (
        guarded.record.container
        if guarded
        else _verified_standalone_container(data)
        if verified_standalone
        else data["container"]
    )
    result.extend([target_container, *command])
    return result


_DEFAULT_EXEC_COMMAND = exec_command


def container_cli(data, arguments):
    live = workspace_service.live_connection()
    return opencode_compat.command(
        data.get("opencode_version", "1.0.0"),
        CONTAINER_OPENCODE,
        arguments,
        server=live["url"] if live and live["workspace"] == data["id"] else None,
    )


def rewrite_localhost(value):
    return re.sub(
        r"(https?://)(?:localhost|127\.0\.0\.1|\[::1\])(?=[:/]|$)",
        r"\1host.containers.internal",
        value,
    )


def rewrite_config(value, key=None):
    if isinstance(value, dict):
        return {name: rewrite_config(item, name) for name, item in value.items()}
    if isinstance(value, list):
        return [rewrite_config(item) for item in value]
    # Redirect service endpoints, not OAuth redirect URIs, shell snippets, or
    # arbitrary strings in user instructions/configuration.
    return (
        rewrite_localhost(value)
        if isinstance(value, str) and key in ("url", "baseURL", "endpoint", "serverUrl")
        else value
    )


def image_preview_cli_config():
    """Freeze the unchanged CLI base for seeding, never a persistent opt-in."""
    source = (
        Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config")))
        / "opencode"
    )
    refusal = (
        "--image-preview requires a regular, user-owned cli.json and config "
        "directory without symlinks or group/world write access."
    )
    try:
        # Do not silently follow a copied-config selector through a symlink.
        if any(path.is_symlink() for path in (source, *source.parents)):
            raise BoxError(refusal)
        try:
            directory = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except FileNotFoundError:
            directory = None
        text = None
        if directory is not None:
            try:
                info = os.fstat(directory)
                if info.st_uid != os.getuid() or info.st_mode & 0o022:
                    raise BoxError(refusal)
                try:
                    descriptor = os.open(
                        "cli.json",
                        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                        dir_fd=directory,
                    )
                except FileNotFoundError:
                    descriptor = None
                if descriptor is not None:
                    with os.fdopen(descriptor, encoding="utf-8", newline="") as stream:
                        info = os.fstat(stream.fileno())
                        if (
                            not stat.S_ISREG(info.st_mode)
                            or info.st_uid != os.getuid()
                            or info.st_nlink != 1
                            or info.st_mode & 0o022
                        ):
                            raise BoxError(refusal)
                        text = stream.read()
            finally:
                os.close(directory)
        config = (
            parse_jsonc(text)
            if text is not None
            else {"$schema": "https://opencode.ai/v2/cli.json"}
        )
        for key in ("prompt", "session"):
            section = config.get(key, {})
            if not isinstance(section, dict):
                raise ValueError("CLI section must be an object")
        # Validate finite JSON values without altering image preferences, other
        # settings, comments or formatting. Only the native client gets the
        # separate two-boolean override, and only for this owner's lifetime.
        encoded = (json.dumps(config, indent=2, allow_nan=False) + "\n").encode()
        return text.encode() if text is not None else encoded
    except (OSError, UnicodeError) as exc:
        raise BoxError(refusal) from exc
    except (ValueError, BoxError) as exc:
        # Never include config text or a parser's source excerpt in diagnostics.
        if isinstance(exc, BoxError) and str(exc) == refusal:
            raise
        raise BoxError(
            "--image-preview requires valid cli.json JSON/JSONC with an object "
            "root and object-valued prompt/session settings; no config was changed."
        ) from exc


def validate_image_preview(version):
    """Return the private CLI bytes validated before registration or reset."""
    if opencode_compat.major(version) != 2:
        raise BoxError("--image-preview requires native OpenCode 2.x.")
    return image_preview_cli_config()


def _config_archive_paths(source):
    if not source.is_dir():
        return
    excluded = (".git", "node_modules")
    available = [source]
    python = sys.version_info[:2]
    legacy_glob = python < (3, 12)
    if legacy_glob:
        import errno

        vanished = {errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP}
    while available:
        directory = available.pop()
        # Match pathlib's scan-error handling on supported Python versions.
        # In 3.12 it ignores open errors, but not errors during iteration.
        opened = False
        try:
            with os.scandir(directory) as scan:
                opened = True
                entries = list(scan)
        except OSError as error:
            if (legacy_glob and not isinstance(error, PermissionError)) or (
                opened and python == (3, 12)
            ):
                raise
            continue
        # Never follow symlinks when scanning host configuration directories.
        for entry in entries:
            if entry.name in excluded:
                continue
            try:
                if entry.is_symlink():
                    continue
            except OSError:
                continue
            yield directory / entry.name
        directories = []
        for entry in entries:
            skip = entry.name in excluded
            if skip and not legacy_glob:
                continue
            try:
                # 3.10 probes target type but still never descends into a link.
                descend = (
                    entry.is_dir() and not entry.is_symlink()
                    if python == (3, 10)
                    else entry.is_dir(follow_symlinks=False)
                )
            except OSError as error:
                if legacy_glob and isinstance(error, PermissionError):
                    break  # Older glob ends descent in this directory.
                if legacy_glob and error.errno not in vanished:
                    raise
                continue
            if descend and not skip:
                directories.append(directory / entry.name)
        available.extend(reversed(directories))


def _is_standalone_seed_secret_file(relative):
    """Exclude host auth/credential/env files when seeding standalone config."""
    parts = [part.lower() for part in relative.parts]
    if any(part in ("secrets", "auth", "tokens", "credentials") for part in parts):
        return True
    name = relative.name.lower()
    return (
        name
        in (
            "auth.json",
            "mcp-auth.json",
            "credentials.json",
            ".env",
            ".npmrc",
            ".netrc",
        )
        or name.startswith(".env.")
        or name.endswith((".pem", ".key"))
        or ("auth" in name and name.endswith(".json"))
        or ("credential" in name and name.endswith(".json"))
        or "token" in name
        or "secret" in name
        or ("account" in name and name.endswith(".json"))
    )


def _read_config_file_nofollow(source_resolved, relative):
    """Open and read a regular file beneath source_resolved without following symlinks."""
    parts = relative.parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        return None
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    skip_errnos = (errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.EISDIR, errno.ENXIO)
    try:
        parent = os.open(source_resolved, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
            return None
        raise
    fd = None
    try:
        for part in parts[:-1]:
            try:
                next_fd = os.open(part, dir_flags, dir_fd=parent)
            except OSError as exc:
                if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
                    return None
                raise
            os.close(parent)
            parent = next_fd
        try:
            fd = os.open(parts[-1], file_flags, dir_fd=parent)
        except OSError as exc:
            if exc.errno in skip_errnos:
                return None
            raise
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return None
        try:
            resolved = (source_resolved / relative).resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            if isinstance(exc, OSError) and exc.errno not in skip_errnos:
                raise
            return None
        if not resolved.is_relative_to(source_resolved):
            return None
        chunks = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks), info.st_mode & 0o777
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)


def config_archive(
    data,
    *,
    image_preview=False,
    image_preview_snapshot=None,
    history_only=False,
    activity_timeline=False,
    inline_timestamps=False,
    standalone=None,
    seed_host_config=False,
):
    """Snapshot user config as bytes. Extracted only inside the container."""
    is_isolated = is_standalone(data) if standalone is None else bool(standalone)
    include_host = (not is_isolated) or bool(seed_host_config)
    source = (
        Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config")))
        / "opencode"
    )
    source_resolved = source.resolve() if include_host and source.is_dir() else None
    release = data.get("opencode_version", "1.0.0")
    v2 = opencode_compat.major(release) == 2
    # Manual sync uses normal config transport but never needs the broader
    # reporting helper. Retain the pre-existing archive for its legacy releases.
    ui_reporting = native_tabs.supports_web_tabs(release) and (
        not history_only or release in native_tabs.AUTO_RESUME_RELEASES
    )
    preview_config = None
    if image_preview:
        if not v2:
            raise BoxError("--image-preview requires native OpenCode 2.x.")
        if not include_host:
            preview_config = b'{"$schema": "https://opencode.ai/v2/cli.json"}\n'
        else:
            preview_config = (
                image_preview_cli_config()
                if image_preview_snapshot is None
                else image_preview_snapshot
            )
    local_plugins = {}
    replacements = {}
    sandbox_version = None
    config_home = data["home"] + "/.config/opencode"
    if ui_reporting:
        if __package__:
            from . import ui_state
        else:
            import ui_state
        if include_host and (
            (source / "plugins/oc-box-ui-state").exists()
            or (source / "plugins/oc-box-ui-state").is_symlink()
        ):
            raise BoxError(
                "Generated UI-state helper conflicts with an existing host plugin."
            )
    if include_host and v2 and source_resolved is not None:
        candidates = set()
        configured = {}
        for filename in ("config.json", "opencode.json", "opencode.jsonc"):
            loaded = _read_config_file_nofollow(source_resolved, Path(filename))
            if loaded is not None:
                config = parse_jsonc(loaded[0].decode())
                for key in ("plugin", "plugins"):
                    for entry in config.get(key, []):
                        target = (
                            entry
                            if isinstance(entry, str)
                            else entry[0]
                            if isinstance(entry, list)
                            else entry.get("package", "")
                        )
                        local = plugin_compat.local_source(target, source)
                        if local:
                            candidates.add(local)
                            configured[target.removeprefix("-")] = local
                        package = plugin_compat.package_target(target)
                        if package:
                            sandbox_version = package[1]
        for folder in ("plugin", "plugins"):
            folder_path = source / folder
            if folder_path.is_dir() and not folder_path.is_symlink():
                candidates.update(
                    file
                    for file in folder_path.glob("*")
                    if not file.is_symlink()
                    and file.is_file()
                    and file.suffix in (".ts", ".js")
                )
        for file in sorted(candidates):
            relative = file.relative_to(source)
            if is_isolated and _is_standalone_seed_secret_file(relative):
                continue
            loaded = _read_config_file_nofollow(source_resolved, relative)
            if loaded is None:
                continue
            text = loaded[0].decode()
            native = "@opencode/plugin" in text or re.search(
                r"export\s+default\s*\{", text
            )
            if (
                "@opencode-ai/plugin" in text
                or not native
                or file in configured.values()
            ):
                original, directory, script = plugin_compat.bridge_file(relative)
                if (source / original).exists() or (source / directory).exists():
                    raise BoxError(
                        "A generated V2 plugin adapter path conflicts with an existing config file; inspect the plugin directory before launching."
                    )
                local_plugins[relative] = (original, directory, script)
                for alias in (
                    str(file),
                    "file://" + str(file),
                    "./" + str(relative),
                    str(relative),
                ):
                    replacements[alias] = config_home + "/" + str(directory)
                replacements[config_home + "/" + str(relative)] = (
                    config_home + "/" + str(directory)
                )
                for target, local in configured.items():
                    if local == file:
                        replacements[target] = config_home + "/" + str(directory)
    buffer = io.BytesIO()
    with (
        gzip.GzipFile(filename="", mode="wb", fileobj=buffer, mtime=0) as compressed,
        tarfile.open(fileobj=compressed, mode="w") as archive,
    ):

        def add_bytes(name, content, mode=0o600):
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = mode
            info.mtime = 0
            archive.addfile(info, io.BytesIO(content))

        for file in (
            sorted(_config_archive_paths(source))
            if include_host and source_resolved is not None
            else ()
        ):
            relative = file.relative_to(source)
            if (
                (image_preview and relative.parts[0] == "cli.json")
                or relative == Path("AGENTS.md")
                or (file.name.startswith("service") and file.suffix == ".json")
                or (is_isolated and _is_standalone_seed_secret_file(relative))
                or (
                    v2
                    and (local_plugins or sandbox_version)
                    and relative == Path("package.json")
                )
            ):
                continue
            loaded = _read_config_file_nofollow(source_resolved, relative)
            if loaded is None:
                continue
            content, mode = loaded
            if relative in local_plugins:
                original, directory, script = local_plugins[relative]
                patched = plugin_compat.copied_source(relative, content)
                add_bytes(str(original), patched, mode)
                add_bytes(str(directory / "index.js"), script)
                add_bytes(
                    str(directory / "package.json"),
                    b'{"type":"module","main":"index.js"}',
                )
                continue
            if len(relative.parts) == 1 and file.name in (
                "config.json",
                "opencode.json",
                "opencode.jsonc",
            ):
                parsed = parse_jsonc(content.decode())
                config = parsed if is_isolated else rewrite_config(parsed)
                if v2:
                    plugin_compat.rewrite_plugins(
                        config,
                        replacements,
                        config_home + "/plugins/oc-box-compat-sandbox",
                    )
                mcp = config.get("mcp", {})
                for server in (mcp.get("servers", mcp)).values():
                    if isinstance(server, dict) and server.get("type") == "local":
                        # A fresh distro must download npx/uvx packages on first
                        # startup; retain explicit per-server overrides.
                        server.setdefault(
                            "timeout",
                            {"catalog": 120000, "execution": 120000}
                            if "servers" in mcp
                            else 120000,
                        )
                # The host config directory is copied, never mounted. Keep
                # absolute local-plugin paths valid with custom XDG roots too.
                content = (
                    json.dumps(config, indent=2)
                    .replace(str(source), data["home"] + "/.config/opencode")
                    .encode()
                )
            add_bytes(str(relative), content, mode)
        if preview_config is not None:
            add_bytes("cli.json", preview_config)
        if v2 and (local_plugins or sandbox_version):
            if any(
                (source / name).exists()
                for name in ("oc-box-v1-bridge.js", "oc-box-v1-provider-config.json")
            ):
                raise BoxError(
                    "Generated V2 plugin bridge resources conflict with existing host config files."
                )
            if sandbox_version and (source / "plugins/oc-box-compat-sandbox").exists():
                raise BoxError(
                    "Generated sandbox adapter conflicts with an existing host plugin."
                )
            add_bytes(
                "oc-box-v1-bridge.js", (PACKAGE / "plugin_bridge.js").read_bytes()
            )
            manifest_loaded = (
                _read_config_file_nofollow(source_resolved, Path("package.json"))
                if source_resolved is not None
                else None
            )
            manifest = (
                parse_jsonc(manifest_loaded[0].decode())
                if manifest_loaded is not None
                else {}
            )
            manifest.setdefault("dependencies", {}).setdefault(
                "@opencode-ai/plugin", "1.19.5"
            )
            if sandbox_version:
                manifest["dependencies"]["opencode-sandbox"] = sandbox_version
                add_bytes(
                    "plugins/oc-box-compat-sandbox/index.js",
                    plugin_compat.sandbox_entry(),
                )
                add_bytes(
                    "plugins/oc-box-compat-sandbox/package.json",
                    b'{"type":"module","main":"index.js"}',
                )
            add_bytes("package.json", json.dumps(manifest).encode())
        kvm_note = (
            " KVM (/dev/kvm) is mapped into this container: if a host-side check outside this container is required, "
            "run it in a disposable VM (for example via QEMU/KVM) rather than directly inside the container, "
            "and clean up the VM and its temporary storage afterward."
            if _has_kvm_device(data)
            else ""
        )
        note = (
            "\n\n# oc-box environment for this launch\n"
            "OpenCode and all tools, MCP servers, formatters, language servers, and plugins run INSIDE a rootless Podman container. "
            "The writable project is at the same path as on the host. The HOME here is a private container volume, not the host home. "
            "For this oc-box launch the host instructions about Bubblewrap, the host network allowlist, and read-only HOME do not apply: Bash is not wrapped in Bubblewrap here and HOME is private writable container storage. You may install packages and modify the container OS. "
            "Do not edit .oc-box-id. Host services are reachable as host.containers.internal."
            f"{kvm_note}\n"
        )
        agents_loaded = (
            _read_config_file_nofollow(source_resolved, Path("AGENTS.md"))
            if include_host and source_resolved is not None
            else None
        )
        original = agents_loaded[0].decode() if agents_loaded is not None else ""
        add_bytes("AGENTS.md", (original + note).encode())
        # A final local-scope overlay enables native integrations only when
        # omitted, and selects the container shell, without changing user files.
        merged = {}
        if include_host and source_resolved is not None:
            for filename in ("config.json", "opencode.json", "opencode.jsonc"):
                loaded = _read_config_file_nofollow(source_resolved, Path(filename))
                if loaded is not None:
                    merged.update(parse_jsonc(loaded[0].decode()))
        if v2 and (local_plugins or sandbox_version):
            provider_raw = {
                key: merged[key] for key in ("provider", "providers") if key in merged
            }
            provider_config = (
                provider_raw if is_isolated else rewrite_config(provider_raw)
            )
            add_bytes(
                "oc-box-v1-provider-config.json", json.dumps(provider_config).encode()
            )
        overlay = {**container_build_config(release), "shell": "/bin/bash"}
        if v2:
            overlay["update"] = "disable"
            overlay["plugins"] = [
                data["home"] + "/.config/opencode/plugins/oc-box-build-permissions"
            ]
        for key in ("formatter",) if v2 else ("lsp", "formatter"):
            if key not in merged:
                overlay[key] = True
        add_bytes("oc-box-profile.json", json.dumps(overlay).encode())
        add_bytes(
            "plugins/oc-box-build-permissions/index.js"
            if v2
            else "plugins/oc-box-build-permissions.js",
            container_build_plugin(release).encode(),
        )
        if v2:
            add_bytes(
                "plugins/oc-box-build-permissions/package.json",
                b'{"type":"module","main":"index.js"}',
            )
            if ui_reporting:
                # Only normal configuration preparation installs this.
                # Native/project/managed plugin policy remains authoritative:
                # unlike the Build helper it gets no final mandatory overlay.
                for name, content in ui_state.package_sources(
                    PACKAGE,
                    include_addons=activity_timeline and not history_only,
                    inline_timestamps=inline_timestamps and not history_only,
                ).items():
                    add_bytes("plugins/oc-box-ui-state/" + name, content)
    return buffer.getvalue()


def verify_standalone_official_digest(version, *, musl=False):
    """Fetch and verify the official OpenCode 2.x ELF SHA-256 via stdlib HTTPS."""
    version = validate_standalone_version(version)
    if opencode_compat.major(version) != 2:
        raise BoxError("--verify-runtime requires native OpenCode 2.x.")
    if __package__:
        from . import native_preflight
    else:
        import native_preflight
    error = (
        f"Cannot verify official OpenCode {version} artifact from npm. "
        "Check registry access or disable --verify-runtime."
    )
    try:
        with loading_stage(
            f"Verifying official OpenCode {version} artifact", stage="version"
        ):
            result = run(
                [
                    *runtime_safeguard.SYSTEM_HELPER,
                    "-c",
                    native_preflight.ARTIFACT_SOURCE,
                    version,
                    *(("--musl",) if musl else ()),
                ],
                cwd="/",
                env={"PATH": runtime_safeguard._HOST_PROBE_PATH, "LANG": "C.UTF-8"},
                stdin=subprocess.DEVNULL,
                timeout=120,
                capture=True,
                private=True,
                check=False,
            )
    except (OSError, ValueError, BoxError):
        raise BoxError(error) from None
    digest = result.stdout.strip() if result.returncode == 0 else ""
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise BoxError(error)
    return digest


def _standalone_container_digest(data, *, materialize=None, container_id=None):
    """Fingerprint or materialize /opt/oc-box/runtime inside a standalone container."""
    if __package__:
        from . import native_preflight
    else:
        import native_preflight
    options = (
        () if materialize is None else ("--materialize", materialize[0], materialize[1])
    )
    target = _verified_standalone_container(data, container_id)
    try:
        result = podman(
            "--remote=false",
            "exec",
            "--workdir",
            "/",
            target,
            *runtime_safeguard.SYSTEM_HELPER,
            "-c",
            native_preflight.FINGERPRINT_SOURCE,
            runtime_safeguard.PREFIX,
            *options,
            env=maintenance_host_env(),
            capture=True,
            private=True,
            check=False,
            timeout=30,
            stdin=subprocess.DEVNULL,
        )
    except (BoxError, OSError, UnicodeError, ValueError):
        return None
    digest = result.stdout.strip()
    return (
        digest
        if result.returncode == 0 and re.fullmatch(r"[0-9a-f]{64}", digest)
        else None
    )


def ensure_opencode_version(data, version, *, path=None, container_id=None):
    """Use exactly the pinned/host release; verify artifact SHA-256 when enabled."""
    guarded = runtime_safeguard.current()
    verified_standalone = (
        not guarded and is_standalone(data) and data.get("verify_runtime") is True
    )
    expected_digest = None
    standalone_target = (
        _verified_standalone_container(data, container_id)
        if verified_standalone
        else None
    )
    if guarded:
        digest = runtime_safeguard.container_digest(sys.modules[__name__], data)
        install = digest != guarded.record.digest
        if (
            install
            and getattr(
                guarded.record,
                "layout",
                runtime_safeguard.native_runtime_guard.LEGACY_LAYOUT,
            )
            == runtime_safeguard.native_runtime_guard.SLOT_LAYOUT
        ):
            raise BoxError(
                "The protected runtime slot did not match the admitted artifact; "
                "in-container npm installation is forbidden for digest-slot workspaces."
            )
        if install and not guarded.transition:
            raise BoxError(
                "The installed OpenCode artifact changed in a guarded workspace; "
                "no replacement runtime was started."
            )
    elif verified_standalone:
        if opencode_compat.major(version) != 2:
            raise BoxError("--verify-runtime requires native OpenCode 2.x.")
        has_pinned = False
        if "runtime_digest" in data:
            pinned_digest = data.get("runtime_digest")
            if not (
                isinstance(pinned_digest, str)
                and re.fullmatch(r"[0-9a-f]{64}", pinned_digest) is not None
            ):
                raise BoxError(
                    "Saved standalone runtime_digest metadata is invalid; "
                    "refusing to launch. Run 'oc-box reset --recreate' to rebuild cleanly."
                )
            if data.get("opencode_version") == version:
                has_pinned = True
                expected_digest = pinned_digest
        if not has_pinned:
            expected_digest = verify_standalone_official_digest(
                version, musl=(data.get("distro") == "alpine")
            )
        observed = (
            _standalone_container_digest(data, container_id=container_id)
            if container_id is not None
            else _standalone_container_digest(data)
        )
        install = observed != expected_digest
        if install and has_pinned:
            raise BoxError(
                "The installed standalone OpenCode binary did not match its pinned SHA-256 digest; "
                "refusing to launch. Run 'oc-box reset --recreate' to rebuild cleanly."
            )
    else:
        current = run(
            exec_command(data, [CONTAINER_OPENCODE, "--version"]),
            capture=True,
            check=False,
            timeout=30,
        )
        install = (
            current.returncode or opencode_compat.version(current.stdout) != version
        )
    if install:
        if guarded:
            runtime_safeguard.install_container(sys.modules[__name__], data)
        elif verified_standalone:
            install_command = ContainerCommand(
                [
                    "podman",
                    "--remote=false",
                    "exec",
                    "--workdir",
                    "/",
                    standalone_target,
                    *runtime_safeguard.SYSTEM_HELPER,
                    "-c",
                    runtime_safeguard._INSTALL_SOURCE,
                    runtime_safeguard.PREFIX,
                    version,
                ],
                maintenance_host_env(),
            )
            run(
                install_command,
                stdin=subprocess.DEVNULL,
                timeout=600,
                preparation="native-cli-install",
                detail_step="npm-cli-install",
            )
            materialized = (
                _standalone_container_digest(
                    data,
                    materialize=(version, expected_digest),
                    container_id=container_id,
                )
                if container_id is not None
                else _standalone_container_digest(
                    data, materialize=(version, expected_digest)
                )
            )
            verified = (
                _standalone_container_digest(data, container_id=container_id)
                if container_id is not None
                else _standalone_container_digest(data)
            )
            if materialized != expected_digest or verified != expected_digest:
                raise BoxError(
                    f"Installed standalone OpenCode {version} failed SHA-256 artifact verification; "
                    "refusing to launch."
                )
        else:
            run(
                exec_command(
                    data,
                    [
                        "npm",
                        "install",
                        "--global",
                        "--force",  # V1 and V2 packages own the same CLI symlink.
                        "--prefix",
                        "/opt/oc-box/runtime",
                        "--no-audit",
                        "--no-fund",
                        f"{'@opencode/cli' if opencode_compat.major(version) == 2 else 'opencode-ai'}@{version}",
                    ],
                ),
                timeout=600,
                preparation="native-cli-install",
                detail_step="npm-cli-install",
            )
    if install or guarded or verified_standalone:
        digest_token = (
            _STANDALONE_RUNTIME_DIGEST.set(expected_digest)
            if verified_standalone and expected_digest is not None
            else None
        )
        container_token = (
            _STANDALONE_RUNTIME_CONTAINER.set(standalone_target)
            if verified_standalone and re.fullmatch(r"[0-9a-f]{64}", standalone_target)
            else None
        )
        try:
            installed = run(
                exec_command(data, [CONTAINER_OPENCODE, "--version"]),
                capture=True,
                timeout=30,
            ).stdout.strip()
        finally:
            if container_token is not None:
                _STANDALONE_RUNTIME_CONTAINER.reset(container_token)
            if digest_token is not None:
                _STANDALONE_RUNTIME_DIGEST.reset(digest_token)
        if opencode_compat.version(installed) != version:
            if guarded:
                raise BoxError(
                    "The live OpenCode version did not match the guarded runtime."
                )
            if is_standalone(data):
                raise BoxError(
                    f"OpenCode version mismatch: standalone workspace pins {version}, container reports {installed!r}. Refusing to launch a different version."
                )
            raise BoxError(
                f"OpenCode version mismatch: host is {version}, container reports {installed!r}. Refusing to launch a different version."
            )
    if verified_standalone and expected_digest is not None:
        if data.get("runtime_digest") != expected_digest:
            data["runtime_digest"] = expected_digest
            if path is not None:
                atomic_json(path, data, durable=True)
    if not lifecycle_output.concise():
        if is_standalone(data):
            startup_output.line(
                f"oc-box: Standalone OpenCode {version} is ready inside the container.",
                flush=True,
            )
        else:
            startup_output.line(
                f"oc-box: OpenCode {version} matches the host version.", flush=True
            )


def prepare_runtime(
    path,
    data,
    version,
    *,
    image_preview=False,
    image_preview_snapshot=None,
    history_only=False,
    activity_timeline=False,
    inline_timestamps=False,
    seed_host_config=False,
):
    # Owning launches carry the preflight bytes past credential prompts/reset;
    # never reopen that CLI input after resource removal.
    if image_preview and opencode_compat.major(version) != 2:
        raise BoxError("--image-preview requires native OpenCode 2.x.")
    standalone = is_standalone(data)
    archive_options = {"history_only": True} if history_only else {}
    if activity_timeline and not history_only:
        archive_options["activity_timeline"] = True
    if inline_timestamps and not history_only:
        archive_options["inline_timestamps"] = True
    if standalone:
        archive_options["standalone"] = True
        if seed_host_config:
            archive_options["seed_host_config"] = True
    archive = (
        config_archive(
            data,
            image_preview=True,
            image_preview_snapshot=image_preview_snapshot,
            **archive_options,
        )
        if image_preview
        else None
    )
    # Install the exact upstream version (pinned standalone or host-matched).
    # Node/npm/uv are also used by the user's ordinary MCP/LSP setup.
    ensure_opencode_version(data, version, path=path)
    v2 = opencode_compat.major(version) == 2
    if v2:
        # Seed the V2-only database from a consistent SQLite snapshot once.
        # Mainline performs its own supported migration; V1 bytes stay intact.
        bridge = (PACKAGE / "opencode_v2_io.py").read_text()
        with _exec_workdir("/"):
            seed_command = exec_command(
                data,
                [
                    *runtime_safeguard.SYSTEM_HELPER,
                    "-c",
                    bridge,
                    "seed",
                    CONTAINER_OPENCODE,
                ],
            )
        run(
            seed_command,
            capture=True,
            timeout=120,
        )
    if archive is None:
        archive = config_archive(data, **archive_options)
    unpack = (PACKAGE / "sync_config.py").read_text()
    with _exec_workdir("/"):
        copy_command = exec_command(
            data,
            [
                *runtime_safeguard.SYSTEM_HELPER,
                "-c",
                unpack,
                version,
                *(["--standalone"] if standalone else []),
            ],
        )
    # binary input requires the binary subprocess mode here.
    try:
        guarded = runtime_safeguard.current()
        copy_options = {
            "env": copy_command.environment,
            "input": archive,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "timeout": 60,
            **getattr(copy_command, "engine_spawn_options", {}),
        }
        proc = (
            history_recovery.run_admitted(
                copy_command,
                lambda: guarded.spawn(sys.modules[__name__]),
                **copy_options,
            )
            if guarded
            else subprocess.run(copy_command, **copy_options)
        )
    except subprocess.TimeoutExpired as exc:
        raise BoxError("Copying configuration into the container timed out.") from exc
    if proc.returncode:
        raise BoxError(
            f"Cannot copy OpenCode config into container (exit {proc.returncode})."
        )
    message = proc.stdout.decode(errors="replace").strip()
    reused = message == "Reusing container plugin dependencies."
    if message:
        if (
            reused
            or message == "Plugin dependencies will be resolved by OpenCode if needed."
        ):
            if not lifecycle_output.concise():
                startup_output.line("oc-box: " + message, flush=True)
        else:
            startup_output.line(
                "oc-box: Configuration copy returned an unrecognized status; checking plugin dependencies.",
                file=sys.stderr,
                flush=True,
            )
    if v2 and not reused:
        # V2 can supply its SDK to local plugins, but unlike V1 it does not
        # automatically install a copied config directory's custom manifest.
        with loading_stage(
            "Installing OpenCode 2.x plugin dependencies", stage="dependencies"
        ):
            npm_options = [
                "--prefix",
                data["home"] + "/.config/opencode",
                "--no-audit",
                "--no-fund",
            ]
            managed = bool(sync_config.sdk_security_overrides(version))
            if managed:
                # npm 10 can hoist the SDK's scoped overrides into a lock
                # that its own `ci` rejects. Give both operations the same
                # shallow layout; unrelated, unmanaged installs keep defaults.
                npm_options.append("--install-strategy=shallow")
                # Resolve without executing package scripts. No private package
                # inventory is uploaded to an advisory service.
                run(
                    exec_command(
                        data,
                        [
                            "npm",
                            "install",
                            *npm_options,
                            "--package-lock-only",
                            "--ignore-scripts",
                        ],
                    ),
                    timeout=600,
                    preparation="plugin-dependencies",
                    detail_step="npm-lock",
                )
                with _exec_workdir("/"):
                    check_lock_command = exec_command(
                        data,
                        [
                            *runtime_safeguard.SYSTEM_HELPER,
                            "-c",
                            unpack,
                            "check-sdk-lock",
                            version,
                        ],
                    )
                checked = run(
                    check_lock_command,
                    check=False,
                    capture=True,
                    private=True,
                    timeout=30,
                )
                lifecycle_output.preparation_detail(
                    "plugin-dependencies",
                    "sdk-lock-check",
                    "launcher",
                    "failure" if checked.returncode else "success",
                    exit_code=checked.returncode
                    if -255 <= checked.returncode <= 255
                    else None,
                )
                if checked.returncode:
                    raise BoxError(
                        "Plugin dependencies contain a known unsafe glob, minimatch, "
                        "cross-spawn, or tar version or their resolution could not be "
                        "verified. "
                        "Review your OpenCode plugin dependency overrides."
                    )
            run(
                exec_command(
                    data,
                    ["npm", "ci" if managed else "install", *npm_options],
                ),
                timeout=600,
                preparation="plugin-dependencies",
                detail_step="npm-install",
            )
            if managed:
                with _exec_workdir("/"):
                    mark_installed_command = exec_command(
                        data,
                        [
                            *runtime_safeguard.SYSTEM_HELPER,
                            "-c",
                            unpack,
                            "mark-sdk-installed",
                            version,
                        ],
                    )
                cached = run(
                    mark_installed_command,
                    check=False,
                    capture=True,
                    private=True,
                    timeout=30,
                )
                lifecycle_output.preparation_detail(
                    "plugin-dependencies",
                    "sdk-installed-check",
                    "launcher",
                    "failure" if cached.returncode else "success",
                    exit_code=cached.returncode
                    if -255 <= cached.returncode <= 255
                    else None,
                )
                if cached.returncode:
                    raise BoxError(
                        "Installed OpenCode plugin dependencies did not match "
                        "their verified npm lock."
                    )
    if not standalone:
        auth = (
            Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local/share")))
            / "opencode/auth.json"
        )
        auth_content = None
        if not v2:
            auth_content = os.environ.get("OPENCODE_AUTH_CONTENT") or (
                auth.read_text() if auth.is_file() else None
            )
        if auth_content:
            json.loads(auth_content)
            target = "import os,pathlib,sys; p=pathlib.Path(os.environ['XDG_DATA_HOME'])/'opencode/auth.json'; p.parent.mkdir(parents=True,exist_ok=True); p.write_text(sys.stdin.read()); p.chmod(0o600)"
            with _exec_workdir("/"):
                auth_write_cmd = exec_command(
                    data, [*runtime_safeguard.SYSTEM_HELPER, "-c", target]
                )
            run(
                auth_write_cmd,
                input=auth_content,
                capture=True,
                timeout=30,
            )
        mcp_auth = auth.with_name("mcp-auth.json")
        if not v2 and mcp_auth.is_file():
            target = "import os,pathlib,sys; p=pathlib.Path(os.environ['XDG_DATA_HOME'])/'opencode/mcp-auth.json'; p.parent.mkdir(parents=True,exist_ok=True); p.write_text(sys.stdin.read()); p.chmod(0o600)"
            with _exec_workdir("/"):
                mcp_auth_cmd = exec_command(
                    data, [*runtime_safeguard.SYSTEM_HELPER, "-c", target]
                )
            run(
                mcp_auth_cmd,
                input=json.dumps(rewrite_config(read_json(mcp_auth))),
                capture=True,
                timeout=30,
            )
        if v2:
            # Credential values move through supported export/import commands and
            # private in-memory capture/stdin, never argv or a host plaintext file.
            exported = run(
                host_command(data, "auth", "export"),
                env=private_host_env(path, data),
                cwd=path.parent / "controller",
                capture=True,
                private=True,
                timeout=120,
            )
            entries = json.loads(exported.stdout)
            if not isinstance(entries, list):
                raise BoxError("Invalid OpenCode 2.x credential export.")
            # Native saved/OAuth credentials remain independent of env forwarding.
            # A vault-first launch must not reintroduce an ambient legacy env blob.
            if credentials.effective_policy(data)["mode"] != "vault" and os.environ.get(
                "OPENCODE_AUTH_CONTENT"
            ):
                overrides = opencode_compat.legacy_credentials(
                    os.environ["OPENCODE_AUTH_CONTENT"]
                )
                replaced = {entry["integrationID"] for entry in overrides}
                entries = [
                    entry
                    for entry in entries
                    if entry.get("integrationID") not in replaced
                ] + overrides
            if entries:
                with _exec_workdir("/"):
                    auth_import_cmd = exec_command(
                        data,
                        [
                            *runtime_safeguard.SYSTEM_HELPER,
                            "-c",
                            bridge,
                            "auth",
                            CONTAINER_OPENCODE,
                        ],
                    )
                run(
                    auth_import_cmd,
                    input=json.dumps(entries),
                    capture=True,
                    private=True,
                    timeout=240,
                )
    if not reused and not v2:
        # Native config/plugin initialization resolves the SDK and enabled local
        # plugins. Run before terminal takeover so cold downloads have visible
        # elapsed-time feedback; warm launches skip this extra process.
        with loading_stage(
            "Resolving OpenCode plugin dependencies (first run or changed configuration)",
            stage="dependencies",
        ):
            run(
                exec_command(
                    data,
                    [CONTAINER_OPENCODE, "debug", "agent", "build"],
                ),
                capture=True,
                timeout=180,
            )
    if v2:
        # Resolve the public readiness boundary before inspecting plugin state;
        # early agent/plugin snapshots can legitimately precede activation.
        with loading_stage(
            "Preparing OpenCode 2.x private service and plugins", stage="service"
        ):
            initialized = run(
                exec_command(
                    data,
                    [
                        *runtime_safeguard.SYSTEM_HELPER,
                        "-c",
                        bridge,
                        "plugins",
                        CONTAINER_OPENCODE,
                    ],
                ),
                capture=True,
                private=True,
                check=False,
                timeout=240,
            )
            if initialized.returncode:
                raise BoxError(
                    opencode_v2_io.fixed_message(initialized.stderr)
                    or f"OpenCode 2.x private service/plugin preparation failed "
                    f"(exit {initialized.returncode})."
                )
            for line in initialized.stdout.splitlines():
                if line.startswith("oc-box: OpenCode 2.x plugin unavailable: "):
                    print(credentials.redact(line), file=sys.stderr, flush=True)
        if (
            not session_file(path).exists()
            and path.with_name("sessions.json").is_file()
        ):
            prior = read_json(path.with_name("sessions.json"))
            atomic_json(
                session_file(path),
                {"sessions": prior.get("sessions", []), "last": prior.get("last")},
            )
    # Also support OpenCode versions that store auth separately from data.
    # Config-directory auth is already part of the config snapshot.


def run_v2_history(data, action, **settings):
    """Use the owning service when present; never elect a host shared service."""
    source_is_live = False
    live_export_transport = False

    def failed(result, fallback):
        message = opencode_v2_io.fixed_message(result.stderr)
        if message in opencode_v2_io.PENDING_MESSAGES:
            error = HistoryPending(message)
            error.history_pending_reason = opencode_v2_io.pending_reason(result.stderr)
            raise error
        error = BoxError(message or fallback)
        if message == opencode_v2_io.HISTORY_TRANSPORT:
            profile = history_reader.snapshot_profile(data.get("opencode_version"))
            error.history_source_read_failed = (
                live_export_transport
                and type(result.returncode) is int
                and result.returncode == 2
                and (
                    profile == "2.3"
                    or (
                        history_reader.audited_disconnect(data.get("opencode_version"))
                        is not None
                        and runtime_safeguard.current() is None
                    )
                )
            )
            error.history_audited_disconnect = (
                error.history_source_read_failed
                and profile in history_reader.SNAPSHOT_24_PLUS
            )
        elif message is not None and message != opencode_v2_io.NOT_READY:
            error.history_contract_refusal = True
        else:
            error.history_retryable = True
        if message == opencode_v2_io.NOT_READY and source_is_live:
            error.history_source_read_failed = True
        raise error

    purge_read = _GUARDED_PURGE_HISTORY.get()
    if purge_read is not None:
        result = purge_read(data, action, settings)
        if result.returncode:
            failed(result, "The sealed guarded history request was refused.")
        return result
    live = workspace_service.live_connection()
    endpoint = (
        {key: live[key] for key in ("url", "password")}
        if live and live["workspace"] == data["id"]
        else None
    )
    reader = history_reader.current()
    worker = _LIVE_EXPORT_WORKER.get()
    recovery_worker = (
        worker is not None
        and reader is not None
        and action in ("sessions", "export")
        and _recovery_reader_eligible(
            data, reader, live, audited=False, guarded_purge=None
        )
    )
    if recovery_worker:
        if __package__:
            from . import live_history_sync
        else:
            import live_history_sync
        rem = float(reader.remaining())
        if rem <= 0:
            raise history_recovery.RecoveryError("deadline")
        try:
            run_kwargs = {
                "session": settings.get("session"),
                "wire": action == "export",
                "timeout": min(180.0, rem),
            }
            if action == "export" and settings.get("if_not_match") is not None:
                run_kwargs["if_not_match"] = settings["if_not_match"]
            result = worker.run(action, **run_kwargs)
        except live_history_sync.LiveWorkerError as exc:
            if not exc.history_source_cleanup_failed and float(reader.remaining()) <= 0:
                raise history_recovery.RecoveryError("deadline") from None
            text = (
                opencode_v2_io.HISTORY_TRANSPORT
                if exc.category == "transport"
                else "OpenCode 2.x history worker timed out."
                if exc.category == "timeout"
                else "OpenCode 2.x history worker failed."
            )
            error = BoxError(text)
            if exc.category in ("timeout", "transport"):
                error.history_source_read_failed = True
            if exc.history_source_cleanup_failed:
                error.history_source_cleanup_failed = True
            raise error from None
        if float(reader.remaining()) <= 0:
            raise history_recovery.RecoveryError("deadline")
        if result.returncode:
            failed(result, "OpenCode 2.x history export helper failed.")
        return result
    stream = history_reader.EXPORTS.get()
    if stream is not None:
        result = stream.run(data, action, settings)
        if result.returncode:
            failed(result, "OpenCode 2.x history export helper failed.")
        return result
    source_is_live = bool(endpoint) and reader is None
    binding = _QUIET_SYNC_BINDING.get()
    quiet_source = workspace_service.quiet_history_source()
    quiet = binding is not None and quiet_source is not None
    live_export_transport = (
        source_is_live and not quiet and action in ("sessions", "export")
    )
    checked_wire = (
        action == "export"
        and source_is_live
        and live is _QUIT_EXPORT_CONNECTION.get()
        and binding is None
        and quiet_source is None
        and runtime_safeguard.current() is None
        and history_recovery.FENCE.get() is None
    )
    worker = _LIVE_EXPORT_WORKER.get()
    if worker is not None and action in ("sessions", "export"):
        if quiet:
            if (
                not source_is_live
                or runtime_safeguard.current() is not None
                or history_recovery.FENCE.get() is not None
                or not binding.start_verified
                or data.get("container") != binding.container
                or quiet_source.connection is not live
                or workspace_service.LIFECYCLE_LOCK.get()
                is not quiet_source._lifecycle_lock
            ):
                raise BoxError("Invalid execution target for the bound history source.")
            if quiet_source.child is None or quiet_source._poll() is not None:
                raise quiet_source.fail("lease-ended")
        if __package__:
            from . import live_history_sync
        else:
            import live_history_sync
        try:
            run_kwargs = {
                "session": settings.get("session"),
                "wire": checked_wire or (quiet and action == "export"),
                "timeout": 180,
            }
            if action == "export" and settings.get("if_not_match") is not None:
                run_kwargs["if_not_match"] = settings["if_not_match"]
            result = worker.run(action, **run_kwargs)
        except live_history_sync.LiveWorkerError as exc:
            text = (
                opencode_v2_io.HISTORY_TRANSPORT
                if exc.category == "transport"
                else "OpenCode 2.x history worker timed out."
                if exc.category == "timeout"
                else "OpenCode 2.x history worker failed."
            )
            error = BoxError(text)
            if exc.category in ("timeout", "transport"):
                error.history_source_read_failed = True
            if exc.history_source_cleanup_failed:
                error.history_source_cleanup_failed = True
            raise error from None
        if result.returncode:
            failed(result, f"podman failed (exit {result.returncode})")
        return result
    if quiet:
        if (
            not source_is_live
            or runtime_safeguard.current() is not None
            or history_recovery.FENCE.get() is not None
            or not binding.start_verified
            or data["container"] != binding.container
        ):
            raise BoxError("Invalid execution target for the bound history source.")
        command = quiet_source.read_command(data, action)
    else:
        script = (PACKAGE / "opencode_v2_io.py").read_text()
        if reader is not None:
            if reader.data["id"] != data["id"] or endpoint is None:
                raise BoxError("History reader does not own this snapshot request.")
            # history_reader.py validates this exact logical argv and rewrites
            # python3 -> /usr/bin/python3 under --workdir / with /usr/bin/python3 -I -S.
            command = reader.command(
                ["python3", "-c", script, action, CONTAINER_OPENCODE]
            )
        else:
            command = exec_command(
                data,
                [
                    *runtime_safeguard.SYSTEM_HELPER,
                    "-c",
                    script,
                    action,
                    CONTAINER_OPENCODE,
                ],
            )
    try:
        result = run(
            command,
            input=json.dumps(
                {
                    "directory": container_project(data),
                    "endpoint": endpoint,
                    **settings,
                    **({"checked_export_wire": True} if checked_wire else {}),
                }
            ),
            capture=True,
            check=False,
            private=True,
            timeout=180,
        )
    except BoxError as error:
        if source_is_live and isinstance(error.__cause__, subprocess.TimeoutExpired):
            error.history_source_read_failed = True
        raise
    if result.returncode:
        # Only a whitelisted constant explanation is ever shown; native errors
        # and private output stay hidden behind the generic exit status.
        failed(result, f"podman failed (exit {result.returncode})")
    if checked_wire or (quiet and action == "export"):
        result.quiet_export_envelope = True
    return result


def _validated_v2_inventory(values, data):
    if not isinstance(values, list):
        raise BoxError("Invalid OpenCode 2.x session inventory.")
    for item in values:
        if (
            not isinstance(item, dict)
            or not valid_session_id(item.get("id"))
            or not isinstance(item.get("location"), dict)
            or opencode_compat.directory({"info": item}) != container_project(data)
            or not isinstance(item.get("time"), dict)
            or not isinstance(item["time"].get("updated"), (int, float))
            or (
                item.get("parentID") is not None
                and not valid_session_id(item["parentID"])
            )
        ):
            raise BoxError("Invalid OpenCode 2.x session inventory entry.")
    if len({item["id"] for item in values}) != len(values):
        raise BoxError("Duplicate OpenCode 2.x session inventory entry.")
    return values


def list_container_sessions(data):
    """V2's CLI lists roots only; use its paginated API for the full inventory."""
    if opencode_compat.major(data.get("opencode_version", "1.0.0")) == 2:
        result = run_v2_history(data, "sessions")
        return _validated_v2_inventory(json.loads(result.stdout), data)
    result = run(
        exec_command(
            data, [CONTAINER_OPENCODE, "--pure", "session", "list", "--format", "json"]
        ),
        capture=True,
        timeout=60,
    )
    return json.loads(result.stdout or "[]")


def refresh_sessions(path, data, *, inventory=None, _inventory_out=None):
    v2 = opencode_compat.major(data.get("opencode_version", "1.0.0")) == 2
    if inventory is not None and not v2:
        raise BoxError("A checked native inventory requires OpenCode 2.x.")
    values = (
        list_container_sessions(data)
        if inventory is None
        else _validated_v2_inventory(inventory, data)
    )
    roots = [
        item
        for item in values
        if opencode_compat.directory({"info": item}) == container_project(data)
        and valid_session_id(item.get("id"))
        and (
            not v2
            or (
                not item.get("parentID")
                and item.get("time", {}).get("archived") is None
            )
        )
    ]
    roots.sort(
        key=lambda item: (
            item.get("time", {}).get("updated", 0) if v2 else item.get("updated", 0)
        ),
        reverse=True,
    )
    state = session_state(path)
    if v2:
        if isinstance(_inventory_out, list):
            _inventory_out.extend(values)
        # A complete, successful inventory is authoritative. Retain the last
        # good archives/host associations for deleted or moved-away sources.
        current = [item["id"] for item in values]
        present = set(current)
        previous = state.get("sessions", [])
        state["missing"] = list(
            dict.fromkeys(
                [
                    ident
                    for ident in state.get("missing", []) + previous
                    if ident not in present
                ]
            )
        )
        state["sessions"] = list(
            dict.fromkeys([ident for ident in previous if ident in present] + current)
        )
        if isinstance(state.get("export_digests"), dict):
            state["export_digests"] = {
                ident: entry
                for ident, entry in state["export_digests"].items()
                if ident in present
            }
        if isinstance(state.get("db_hashes"), dict):
            state["db_hashes"] = {
                ident: entry
                for ident, entry in state["db_hashes"].items()
                if ident in present
            }
        state["last"] = roots[0]["id"] if roots else None
    else:
        state["sessions"] = list(
            dict.fromkeys(state.get("sessions", []) + [item["id"] for item in roots])
        )
    if roots:
        state["last"] = roots[0]["id"]
    atomic_json(session_file(path), state)
    return state


_DEFAULT_REFRESH_SESSIONS = refresh_sessions


def valid_session_id(value):
    return (
        isinstance(value, str) and re.fullmatch(r"ses[A-Za-z0-9_-]+", value) is not None
    )


def restore_archive_directory(exported, project):
    """Verify a host archive's origin before undoing mainline's import rebinding."""
    directory = Path(opencode_compat.directory(exported)).resolve()
    folder = directory.parent
    if (
        directory.name != "controller"
        or folder.parent != state_root() / "workspaces"
        or not re.fullmatch(r"[0-9a-f]{32}", folder.name)
    ):
        return False
    ident = exported["info"]["id"]
    # Plain purge retains minimal archive provenance outside the active registry
    # so a host archive remains recoverable after retiring its old workspace.
    if not (folder / "workspace.json").is_file():
        folder = state_root() / "retired" / folder.name
    registry = folder / "workspace.json"
    saved = folder / "history" / (ident + ".json")
    if not registry.is_file() or not saved.is_file():
        return False
    origin = read_json(registry)
    archive = read_json(saved)
    validate_session_export(archive, ident)
    # A V1 archive may now be exported by V2 after upstream migration. Its
    # saved origin determines the namespace, not the live export's schema.
    namespace = folder.name + ("-v2" if opencode_compat.native(archive) else "")
    prefix = "ses_" + hashlib.sha256(namespace.encode()).hexdigest()[:12] + "_"
    if not ident.startswith(prefix):
        return False
    if origin.get("id") != folder.name or any(
        not isinstance(value, str) or Path(value).resolve() != Path(project).resolve()
        for value in (origin.get("project"), opencode_compat.directory(archive))
    ):
        return False
    # Keep the current host transcript, including any work after its last sync.
    # The private registry/export establish the project, not the archive title.
    opencode_compat.set_directory(exported, project)
    startup_output.line(
        "oc-box: Verified oc-box archive origin; restored its project directory for import.",
        flush=True,
    )
    return True


def export_host_session(path, data, ident):
    """Export only the selected host conversation; never mount the host DB."""
    if not valid_session_id(ident):
        raise BoxError("Invalid host session ID.")
    result = run(
        host_command(data, "--pure", "export", ident),
        env=private_host_env(path, data),
        cwd=path.parent / "controller",
        capture=True,
        timeout=60,
    )
    try:
        exported = json.loads(result.stdout)
    except ValueError as exc:
        raise BoxError(
            "Host session export is invalid/incomplete; nothing was imported."
        ) from exc
    validate_session_export(exported, ident)
    if exported["info"].get("parentID"):
        raise BoxError("Import the parent conversation, not a subagent session.")
    directory = opencode_compat.directory(exported)
    if (
        not isinstance(directory, str)
        or Path(directory).resolve() != Path(data["project"]).resolve()
    ) and not (
        isinstance(directory, str)
        and restore_archive_directory(exported, data["project"])
    ):
        raise BoxError(
            f"Host session belongs to {directory!r}, not {data['project']}. Select its original project with --project. "
            "An oc-box archive also needs its original host registry and history/ export, or the retired archive provenance retained by plain purge, to verify the project."
        )
    return exported


def validate_session_export(exported, ident):
    """Check transcript identities before copying or accepting an import."""
    if (
        not isinstance(exported, dict)
        or not isinstance(exported.get("info"), dict)
        or exported["info"].get("id") != ident
        or not isinstance(exported.get("messages"), list)
    ):
        raise BoxError("Invalid session export.")
    if opencode_compat.native(exported):
        try:
            opencode_compat.validate_native(exported, ident)
        except ValueError as exc:
            raise BoxError(str(exc)) from exc
        return
    messages, parts = set(), set()
    for message in exported["messages"]:
        if not isinstance(message, dict) or not isinstance(message.get("info"), dict):
            raise BoxError("Invalid exported message.")
        info = message.get("info", {})
        mid = info.get("id")
        if (
            not isinstance(mid, str)
            or not re.fullmatch(r"msg[A-Za-z0-9_-]+", mid)
            or mid in messages
            or info.get("sessionID") != ident
            or not isinstance(message.get("parts"), list)
        ):
            raise BoxError("Invalid exported message identity.")
        messages.add(mid)
        for part in message["parts"]:
            if not isinstance(part, dict):
                raise BoxError("Invalid exported part.")
            pid = part.get("id")
            if (
                not isinstance(pid, str)
                or not re.fullmatch(r"prt[A-Za-z0-9_-]+", pid)
                or pid in parts
                or part.get("sessionID") != ident
                or part.get("messageID") != mid
            ):
                raise BoxError("Invalid exported part identity.")
            parts.add(pid)


def _valid_sha256(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _export_digest_context(data, ident, host_id, checkpoint):
    return hashlib.sha256(
        json.dumps(
            {
                "v": 1,
                "workspace_id": data.get("id"),
                "project": data.get("project"),
                "container_project": container_project(data),
                "session_id": ident,
                "host_id": host_id,
                "synced": checkpoint,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()


def _export_digest_entry(data, ident, host_id, checkpoint, export_sha256, target):
    if (
        not valid_session_id(ident)
        or not valid_session_id(host_id)
        or not _valid_sha256(checkpoint)
        or not _valid_sha256(export_sha256)
    ):
        return None
    try:
        info = Path(target).lstat()
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_size <= 0:
        return None
    return {
        "sha256": export_sha256,
        "ctx": _export_digest_context(data, ident, host_id, checkpoint),
        "size": info.st_size,
    }


def _eligible_export_digest(
    data,
    state,
    ident,
    archives,
    *,
    allow_background=False,
    verified_archives=None,
    verified_archive_keys=None,
):
    reader = history_reader.current()
    guarded_purge = _GUARDED_PURGE_HISTORY.get()
    live = workspace_service.live_connection()
    recovery_ok = (
        reader is not None
        and _LIVE_EXPORT_WORKER.get() is not None
        and _recovery_reader_eligible(
            data, reader, live, audited=False, guarded_purge=guarded_purge
        )
    )
    if (
        (
            not recovery_ok
            and (reader is not None or history_recovery.FENCE.get() is not None)
        )
        or guarded_purge is not None
        or runtime_safeguard.current() is not None
        or (not allow_background and _LIVE_EXPORT_WORKER.get() is None)
        or opencode_compat.major(data.get("opencode_version", "1.0.0")) != 2
    ):
        return None
    checkpoint = state.get("synced", {}).get(ident)
    host_id = state.get("host_sessions", {}).get(ident)
    digests = state.get("export_digests")
    entry = digests.get(ident) if isinstance(digests, dict) else None
    if (
        not _valid_sha256(checkpoint)
        or not valid_session_id(host_id)
        or not isinstance(entry, dict)
        or not _valid_sha256(entry.get("sha256"))
        or type(entry.get("size")) is not int
        or entry["size"] <= 0
        or entry.get("ctx") != _export_digest_context(data, ident, host_id, checkpoint)
    ):
        return None
    target = archives / (host_id + ".json")
    if verified_archive_keys is not None:
        cache_key = (target, checkpoint, entry["size"])
        if cache_key in verified_archive_keys:
            return entry["sha256"] if verified_archive_keys[cache_key] is True else None
    if verified_archives is not None and ident in verified_archives:
        if verified_archives[ident] is not True:
            return None
        db_hashes = state.get("db_hashes")
        db_entry = db_hashes.get(ident) if isinstance(db_hashes, dict) else None
        if isinstance(db_entry, dict) and db_entry.get("size") == entry["size"]:
            return entry["sha256"]
    if not _archive_matches_checkpoint(target, checkpoint, entry["size"]):
        return None
    return entry["sha256"]


def _inventory_item_sha256(item):
    return hashlib.sha256(
        json.dumps(
            item, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
    ).hexdigest()


def _valid_db_hash_entry(entry):
    if not isinstance(entry, dict):
        return False
    keys = set(entry)
    if keys == {"sha256", "ctx", "size"}:
        pass
    elif keys == {"sha256", "ctx", "size", "interrupted"}:
        if entry.get("interrupted") is not True:
            return False
    else:
        return False
    return (
        _valid_sha256(entry.get("sha256"))
        and _valid_sha256(entry.get("ctx"))
        and type(entry.get("size")) is int
        and entry["size"] > 0
    )


def _db_hash_context(
    data,
    ident,
    host_id,
    checkpoint,
    schema_sha256,
    inventory_sha256,
    *,
    interrupted=False,
):
    return hashlib.sha256(
        json.dumps(
            {
                "v": 1,
                "workspace_id": data.get("id"),
                "project": data.get("project"),
                "container_project": container_project(data),
                "opencode_version": data.get("opencode_version"),
                "session_id": ident,
                "host_id": host_id,
                "synced": checkpoint,
                "schema_sha256": schema_sha256,
                "inventory_sha256": inventory_sha256,
                "omitted": 1 if interrupted else 0,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()


def _db_hash_entry(
    data,
    ident,
    host_id,
    checkpoint,
    db_sha256,
    schema_sha256,
    inventory_sha256,
    target,
    *,
    interrupted=False,
):
    if (
        not valid_session_id(ident)
        or not valid_session_id(host_id)
        or not _valid_sha256(checkpoint)
        or not _valid_sha256(db_sha256)
        or not _valid_sha256(schema_sha256)
        or not _valid_sha256(inventory_sha256)
        or not isinstance(data.get("opencode_version"), str)
        or not data["opencode_version"]
    ):
        return None
    try:
        info = Path(target).lstat()
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_size <= 0:
        return None
    entry = {
        "sha256": db_sha256,
        "ctx": _db_hash_context(
            data,
            ident,
            host_id,
            checkpoint,
            schema_sha256,
            inventory_sha256,
            interrupted=bool(interrupted),
        ),
        "size": info.st_size,
    }
    if interrupted:
        entry["interrupted"] = True
    return entry


def _db_hashes_commitment(db_hashes, inventory_sids, ineligible):
    """Cryptographically commit to all non-ineligible db_hashes entries."""
    h = hashlib.sha256(b"oc-box-db-hashes-v1\0")
    for sid in sorted(inventory_sids):
        if sid in ineligible:
            continue
        entry = db_hashes.get(sid)
        if not _valid_db_hash_entry(entry):
            return None
        h.update(sid.encode("utf-8"))
        h.update(b"\0")
        h.update(entry["sha256"].encode("ascii"))
        h.update(b"\0")
        h.update(entry["ctx"].encode("ascii"))
        h.update(b"\0")
        h.update(str(entry["size"]).encode("ascii"))
        h.update(b"\0")
        if entry.get("interrupted") is True:
            h.update(b"interrupted\0")
    return h.hexdigest()


def _db_snapshot_stamp_context(
    data,
    disk_state_sha256,
    schema_sha256,
    inventory_sids_sha256,
    ineligible_sorted,
    db_hashes_sha256,
):
    return hashlib.sha256(
        json.dumps(
            {
                "v": 2,
                "workspace_id": data.get("id"),
                "project": data.get("project"),
                "container_project": container_project(data),
                "opencode_version": data.get("opencode_version"),
                "disk_state_sha256": disk_state_sha256,
                "schema_sha256": schema_sha256,
                "inventory_sids_sha256": inventory_sids_sha256,
                "ineligible": ineligible_sorted,
                "db_hashes_sha256": db_hashes_sha256,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()


def _inventory_sids_sha256(sids):
    return hashlib.sha256(
        json.dumps(sorted(sids), separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _eligible_db_snapshot_stamp(data, state, inventory_sids):
    """Return validated whole-DB disk-state stamp when safe to short-circuit a zero-write DB."""
    if not inventory_sids or any(not valid_session_id(sid) for sid in inventory_sids):
        return None
    stamp = state.get("db_snapshot_stamp")
    db_hashes = state.get("db_hashes")
    if (
        not isinstance(stamp, dict)
        or set(stamp) != {"disk_state_sha256", "schema_sha256", "ctx", "ineligible"}
        or not _valid_sha256(stamp.get("disk_state_sha256"))
        or not _valid_sha256(stamp.get("schema_sha256"))
        or not _valid_sha256(stamp.get("ctx"))
        or not isinstance(stamp.get("ineligible"), list)
        or not isinstance(db_hashes, dict)
    ):
        return None
    inv_set = set(inventory_sids)
    inelig = set()
    for sid in stamp["ineligible"]:
        if not valid_session_id(sid) or sid not in inv_set:
            return None
        inelig.add(sid)
    inelig_sorted = sorted(inelig)
    if stamp["ineligible"] != inelig_sorted:
        return None
    hashes_commit = _db_hashes_commitment(db_hashes, inventory_sids, inelig)
    if hashes_commit is None:
        return None
    expected_ctx = _db_snapshot_stamp_context(
        data,
        stamp["disk_state_sha256"],
        stamp["schema_sha256"],
        _inventory_sids_sha256(inventory_sids),
        inelig_sorted,
        hashes_commit,
    )
    if stamp["ctx"] != expected_ctx:
        return None
    return {
        "disk_state_sha256": stamp["disk_state_sha256"],
        "schema_sha256": stamp["schema_sha256"],
        "ineligible": frozenset(inelig),
    }


def _db_hash_candidate(state, ident, archives, inventory_by_sid):
    checkpoint = state.get("synced", {}).get(ident)
    host_id = state.get("host_sessions", {}).get(ident)
    db_hashes = state.get("db_hashes")
    entry = db_hashes.get(ident) if isinstance(db_hashes, dict) else None
    inv_sha = (
        inventory_by_sid.get(ident) if isinstance(inventory_by_sid, dict) else None
    )
    if (
        not _valid_sha256(checkpoint)
        or not valid_session_id(host_id)
        or not _valid_sha256(inv_sha)
        or not _valid_db_hash_entry(entry)
    ):
        return None
    return (host_id, checkpoint, inv_sha, entry, archives / (host_id + ".json"))


def _recovery_reader_eligible(data, reader, live, *, audited=False, guarded_purge=None):
    """True only for a live, non-audited, fenced post-stop Reader matching this workspace."""
    reader_cls = getattr(history_reader, "Reader", None)
    fence = history_recovery.FENCE.get()
    ws_id = data.get("id")
    container_id = data.get("container")
    return (
        isinstance(ws_id, str)
        and bool(ws_id)
        and isinstance(container_id, str)
        and bool(container_id)
        and opencode_compat.major(data.get("opencode_version", "1.0.0")) == 2
        and not audited
        and guarded_purge is None
        and _GUARDED_PURGE_HISTORY.get() is None
        and runtime_safeguard.current() is None
        and _QUIET_SYNC_BINDING.get() is None
        and workspace_service.quiet_history_source() is None
        and isinstance(reader_cls, type)
        and isinstance(reader, reader_cls)
        and getattr(reader, "audited_host", None) is None
        and not getattr(reader, "audited_startup", False)
        and getattr(reader, "_runtime_digest", None) is None
        and isinstance(fence, tuple)
        and len(fence) == 2
        and isinstance(fence[1], history_recovery.Source)
        and fence[1].container_id == container_id
        and fence[1].runtime_digest is None
        and isinstance(reader.child, _SUBPROCESS_POPEN)
        and reader.child.poll() is None
        and isinstance(getattr(reader, "data", None), dict)
        and reader.data.get("id") == ws_id
        and reader.data.get("container") == container_id
        and reader.data.get("home") == data.get("home")
        and container_project(reader.data) == container_project(data)
        and reader.data.get("opencode_version") == data.get("opencode_version")
        and isinstance(getattr(reader, "connection", None), dict)
        and isinstance(live, dict)
        and live.get("workspace") == ws_id
        and {k: reader.connection.get(k) for k in ("url", "password")}
        == {k: live.get(k) for k in ("url", "password")}
    )


def _quiet_sync_source_eligible(
    data, worker, live, *, audited=False, guarded_purge=None
):
    """True only for an exact, verified quiet-source manual sync matching this container."""
    binding = _QUIET_SYNC_BINDING.get()
    quiet_source = workspace_service.quiet_history_source()
    ws_id = data.get("id")
    container_id = data.get("container")
    return (
        isinstance(ws_id, str)
        and bool(ws_id)
        and isinstance(container_id, str)
        and bool(container_id)
        and opencode_compat.major(data.get("opencode_version", "1.0.0")) == 2
        and not audited
        and guarded_purge is None
        and runtime_safeguard.current() is None
        and history_reader.current() is None
        and history_recovery.FENCE.get() is None
        and isinstance(binding, _QuietSyncBinding)
        and binding.start_verified is True
        and container_id == binding.container
        and isinstance(quiet_source, workspace_service.HistorySource)
        and getattr(quiet_source, "exact", False) is True
        and getattr(quiet_source, "stopped_source", False) is True
        and workspace_service.LIFECYCLE_LOCK.get() is not None
        and getattr(quiet_source, "_lifecycle_lock", None)
        is workspace_service.LIFECYCLE_LOCK.get()
        and isinstance(getattr(quiet_source, "data", None), dict)
        and quiet_source.data.get("id") == ws_id
        and quiet_source.data.get("container") == container_id
        and quiet_source.data.get("home") == data.get("home")
        and quiet_source.data.get("opencode_version") == data.get("opencode_version")
        and isinstance(getattr(quiet_source, "child", None), _SUBPROCESS_POPEN)
        and quiet_source.child.poll() is None
        and live is not None
        and live is getattr(quiet_source, "connection", None)
        and live.get("workspace") == ws_id
        and worker is not None
        and callable(getattr(worker, "db_session_hashes", None))
    )


def _eligible_db_hash(
    data,
    state,
    ident,
    archives,
    *,
    db_snapshot,
    inventory_by_sid,
    force_full=(),
    verified_archives=None,
):
    live = workspace_service.live_connection()
    reader = history_reader.current()
    worker = _LIVE_EXPORT_WORKER.get()
    guarded_purge = _GUARDED_PURGE_HISTORY.get()
    ordinary_quit_ok = (
        reader is None
        and guarded_purge is None
        and history_recovery.FENCE.get() is None
        and runtime_safeguard.current() is None
        and _QUIET_SYNC_BINDING.get() is None
        and workspace_service.quiet_history_source() is None
        and worker is not None
        and live is not None
        and live.get("workspace") == data.get("id")
        and live is _QUIT_EXPORT_CONNECTION.get()
    )
    recovery_ok = _recovery_reader_eligible(
        data, reader, live, audited=False, guarded_purge=guarded_purge
    )
    quiet_sync_ok = _quiet_sync_source_eligible(
        data, worker, live, audited=False, guarded_purge=guarded_purge
    )
    if (
        not (ordinary_quit_ok or recovery_ok or quiet_sync_ok)
        or opencode_compat.major(data.get("opencode_version", "1.0.0")) != 2
        or ident in force_full
        or not isinstance(db_snapshot, dict)
        or db_snapshot.get("ok") is not True
        or db_snapshot.get("available") is not True
    ):
        return False
    schema_sha256 = db_snapshot.get("schema_sha256")
    hashes = db_snapshot.get("hashes")
    ineligible = db_snapshot.get("ineligible")
    if (
        not _valid_sha256(schema_sha256)
        or not isinstance(hashes, dict)
        or not isinstance(ineligible, (list, set, frozenset))
        or ident in ineligible
    ):
        return False
    live_db_sha = hashes.get(ident)
    if not _valid_sha256(live_db_sha):
        return False
    cand = _db_hash_candidate(state, ident, archives, inventory_by_sid)
    if cand is None:
        return False
    host_id, checkpoint, inv_sha, entry, target = cand
    if entry["sha256"] != live_db_sha:
        return False
    if entry["ctx"] != _db_hash_context(
        data,
        ident,
        host_id,
        checkpoint,
        schema_sha256,
        inv_sha,
        interrupted=(entry.get("interrupted") is True),
    ):
        return False
    if verified_archives is not None:
        return bool(verified_archives.get(ident) is True)
    return _archive_matches_checkpoint(target, checkpoint, entry["size"])


def export_container_session(data, ident, *, if_not_match=None, digest_out=None):
    if opencode_compat.major(data.get("opencode_version", "1.0.0")) == 2:
        kwargs = {"session": ident}
        if if_not_match is not None:
            kwargs["if_not_match"] = if_not_match
        result = run_v2_history(data, "export", **kwargs)
        if getattr(result, "export_unchanged", False) is True:
            sha256 = getattr(result, "export_sha256", None)
            if (
                if_not_match is None
                or sha256 != if_not_match
                or not isinstance(digest_out, dict)
            ):
                raise BoxError(
                    "Unexpected unchanged OpenCode 2.x session export reply."
                )
            digest_out["unchanged"] = True
            digest_out["sha256"] = sha256
            digest_out["interrupted"] = bool(
                getattr(result, "export_interrupted", False)
            )
            return None
        exported = json.loads(result.stdout)
        if getattr(result, "quiet_export_envelope", False) is True:
            if not isinstance(exported, dict) or set(exported) != {"data"}:
                raise BoxError("Invalid OpenCode 2.x session export envelope.")
            exported = exported["data"]
        validate_session_export(exported, ident)
        if opencode_compat.directory(exported) != container_project(data):
            raise BoxError(
                "OpenCode 2.x session moved outside this workspace directory."
            )
        guarded_purge = _GUARDED_PURGE_HISTORY.get()
        if guarded_purge is not None:
            guarded_purge.verify_source_projection(ident, exported)
        if isinstance(digest_out, dict):
            sha256 = getattr(result, "export_sha256", None)
            if _valid_sha256(sha256):
                digest_out["sha256"] = sha256
        return exported
    # Podman gives the child a pipe even when host output is a regular file.
    # Spool in-container too to avoid mainline's large-stdout truncation.
    spool = """import shutil,subprocess,sys,tempfile
with tempfile.TemporaryFile() as output:
    result=subprocess.run([sys.argv[2],*__import__('json').loads(sys.argv[3])],stdout=output)
    if result.returncode: sys.exit(result.returncode)
    output.seek(0)
    shutil.copyfileobj(output,sys.stdout.buffer)
    sys.stdout.buffer.flush()
"""
    result = run(
        exec_command(
            data,
            [
                *runtime_safeguard.SYSTEM_HELPER,
                "-c",
                spool,
                ident,
                CONTAINER_OPENCODE,
                json.dumps(container_cli(data, ["--pure", "export", ident])[1:]),
            ],
        ),
        capture=True,
        timeout=60,
    )
    return json.loads(result.stdout)


_DEFAULT_EXPORT_CONTAINER_SESSION = export_container_session


def verify_session_import(data, exported, imported):
    """Verify all transcript content, tolerating one known schema omission.

    Mainline ToolStatePending owns `raw`; the other tool-state schemas strip
    stale raw buffers on import. Permit only its removal from a nonpending
    tool state. Do not ignore changes to raw when it is present in both copies,
    nested user data named raw, or pending raw buffers required for replay.
    """
    ident = exported["info"]["id"]
    validate_session_export(exported, ident)
    validate_session_export(imported, ident)
    if opencode_compat.native(exported):
        if (
            not opencode_compat.native(imported)
            or opencode_compat.directory(imported) != container_project(data)
            or imported["messages"] != exported["messages"]
        ):
            raise BoxError(
                "Imported OpenCode 2.x session verification failed: project or transcript differs."
            )
        return 0
    expected = {message["info"]["id"]: message for message in exported["messages"]}
    actual = {message["info"]["id"]: message for message in imported["messages"]}
    expected = json.loads(json.dumps(expected))
    omitted = 0
    for mid, message in expected.items():
        actual_parts = {
            part["id"]: part for part in actual.get(mid, {}).get("parts", [])
        }
        for part in message["parts"]:
            other = actual_parts.get(part["id"], {})
            state = part.get("state")
            other_state = other.get("state")
            if (
                part.get("type") == other.get("type") == "tool"
                and isinstance(state, dict)
                and isinstance(other_state, dict)
                and state.get("status") in ("running", "completed", "error")
                and state.get("status") == other_state.get("status")
                and "raw" in state
                and "raw" not in other_state
            ):
                del state["raw"]
                omitted += 1
    if (
        imported["info"].get("directory") != container_project(data)
        or actual != expected
    ):
        raise BoxError(
            "Imported session verification failed: project, message, or part content differs "
            f"(source: {len(expected)} messages/{sum(len(m['parts']) for m in expected.values())} parts; "
            f"container: {len(actual)} messages/{sum(len(m['parts']) for m in actual.values())} parts)."
        )
    return omitted


def import_host_session(path, data, exported):
    """Import once, verify the full transcript, then select it for resume."""
    ident = exported["info"]["id"]
    validate_session_export(exported, ident)
    state = session_state(path)
    backup = (
        path.parent
        / ("imports-v2" if opencode_compat.native(exported) else "imports")
        / (ident + ".json")
    )
    existing = any(item.get("id") == ident for item in list_container_sessions(data))
    if existing:
        if not backup.is_file() or ident in state.get("imported_from_host", {}):
            raise BoxError(
                f"Session {ident} already exists in this container; it was not overwritten. Run oc-box normally to resume it."
            )
        # A previous mainline import succeeded but our verification was rejected
        # or interrupted. Recheck its ORIGINAL recovery export without touching
        # the container DB or replacing it with a newer host conversation.
        exported = read_json(backup)
        validate_session_export(exported, ident)
        if opencode_compat.directory(exported) != data["project"]:
            raise BoxError(
                "Recovery export belongs to another project; nothing was overwritten."
            )
        startup_output.line(
            "oc-box: Rechecking the previous import; existing container history will not be overwritten.",
            flush=True,
        )
    else:
        transfer_host_session(path, data, exported, backup)
    imported = export_container_session(data, ident)
    try:
        omitted = verify_session_import(data, exported, imported)
    except BoxError as exc:
        raise BoxError(
            f"{exc} OpenCode was not launched. Original host session and recovery export are intact at {backup}. "
            "No existing container history was overwritten."
        ) from exc
    state["sessions"] = list(dict.fromkeys(state.get("sessions", []) + [ident]))
    state["last"] = ident
    state.setdefault("imported_from_host", {})[ident] = {"backup": str(backup)}
    atomic_json(session_file(path), state)
    if omitted:
        startup_output.line(
            f"oc-box: Verified {omitted} obsolete nonpending tool raw buffer(s) omitted by mainline import.",
            flush=True,
        )
    startup_output.line(
        f"oc-box: {'Recovered' if existing else 'Imported'} host session {ident} ({len(exported['messages'])} messages); original host conversation retained.",
        flush=True,
    )
    return state


def transfer_host_session(path, data, exported, backup):
    # Keep a private host-side source export for recovery. Never place the
    # transcript in the writable project or pass host filenames to the agent.
    atomic_json(backup, exported)
    transfer = """import pathlib,subprocess,sys,tempfile
with tempfile.TemporaryDirectory(prefix='oc-box-import-') as directory:
    target=pathlib.Path(directory)/'session.json'
    with target.open('x') as output:
        target.chmod(0o600)
        output.write(sys.stdin.read())
    args=__import__('json').loads(sys.argv[2]); args=[str(target) if arg=='OC_BOX_IMPORT_FILE' else arg for arg in args]
    result=subprocess.run([sys.argv[1],*args])
    sys.exit(result.returncode)
"""
    payload = json.loads(json.dumps(exported))
    opencode_compat.set_directory(payload, container_project(data))
    # Import is workspace activity: otherwise a newer pre-existing conversation
    # would immediately displace this older imported session on the next launch.
    payload["info"].setdefault("time", {})["updated"] = max(
        int(time.time() * 1000), payload["info"].get("time", {}).get("updated", 0)
    )
    run(
        exec_command(
            data,
            [
                *runtime_safeguard.SYSTEM_HELPER,
                "-c",
                transfer,
                CONTAINER_OPENCODE,
                json.dumps(
                    container_cli(data, ["--pure", "import", "OC_BOX_IMPORT_FILE"])[1:]
                ),
            ],
        ),
        input=json.dumps(payload),
        capture=True,
        timeout=60,
    )


def _namespaced_archive_id(namespace, ident, prefix):
    # OpenCode orders messages/parts by ID. Keep the original sortable suffix.
    return prefix + "_" + namespace + "_" + ident.split("_", 1)[-1]


def _archive_namespace(workspace_id):
    return hashlib.sha256(workspace_id.encode()).hexdigest()[:12]


def archive_id(workspace_id, ident, prefix):
    return _namespaced_archive_id(_archive_namespace(workspace_id), ident, prefix)


def archive_session(export, data, *, copy_payload=True):
    """Namespace container-controlled IDs before importing to the host DB."""
    if (
        not isinstance(export, dict)
        or not isinstance(export.get("info"), dict)
        or not isinstance(export.get("messages"), list)
    ):
        raise BoxError("Invalid container session export")
    if not valid_session_id(export["info"].get("id")):
        raise BoxError("Invalid container session ID")
    if opencode_compat.native(export):
        namespace = _archive_namespace(data["id"] + "-v2")
        return opencode_compat.native_archive(
            export,
            data,
            lambda ident, prefix: _namespaced_archive_id(namespace, ident, prefix),
            copy_payload=copy_payload,
        )
    # Only schema identity fields are changed; conversation/tool text is intact.
    result = json.loads(json.dumps(export)) if copy_payload else export
    namespace = _archive_namespace(data["id"])
    mapping = {}
    info = result["info"]
    mapping[info["id"]] = _namespaced_archive_id(namespace, info["id"], "ses")
    for message in result["messages"]:
        ident = message["info"]["id"]
        if not isinstance(ident, str) or not re.fullmatch(r"msg[A-Za-z0-9_-]+", ident):
            raise BoxError("Invalid exported message ID")
        mapping[ident] = _namespaced_archive_id(namespace, ident, "msg")
        for part in message["parts"]:
            if not isinstance(part.get("id"), str) or not re.fullmatch(
                r"prt[A-Za-z0-9_-]+", part["id"]
            ):
                raise BoxError("Invalid exported part ID")
            mapping[part["id"]] = _namespaced_archive_id(namespace, part["id"], "prt")

    def remap(value):
        if isinstance(value, list):
            return [remap(item) for item in value]
        if isinstance(value, dict):
            return {
                key: mapping.get(item, item)
                if key in ("id", "sessionID", "messageID", "parentID", "partID")
                and isinstance(item, str)
                else remap(item)
                for key, item in value.items()
            }
        return value

    result = remap(result)
    result["info"]["directory"] = data["project"]
    result["info"].pop("parentID", None)
    result["info"].pop("permission", None)
    result["info"]["title"] = f"[oc-box {Path(data['project']).name}] " + info.get(
        "title", "Session"
    )
    return result


def _run_host_archive(path, data, *arguments, **options):
    reader = history_reader.current()
    host = getattr(reader, "audited_host", None)
    env = private_host_env(path, data)
    cwd = path.parent / "controller"
    if host is None:
        run_options = {"timeout": 60, **options}
        return run(
            host_command(data, *arguments),
            env=env,
            cwd=cwd,
            capture=True,
            **run_options,
        )

    if __package__:
        from . import history_overlap_writer
    else:
        import history_overlap_writer

    # Start a fresh direct server for every action, including readback. Native
    # --standalone reopens process.execPath and would lose the pinned ELF.
    deadline = time.monotonic() + min(60, reader.remaining())
    try:
        with history_overlap_writer.pinned_archive_service(
            host,
            env,
            cwd,
            gate=history_recovery.admit,
            deadline=deadline,
            version=data["opencode_version"],
        ) as endpoint:
            timeout = deadline - time.monotonic()
            if timeout <= 0:
                raise history_recovery.RecoveryError("deadline")
            audited_options = dict(options)
            audited_options.pop("timeout", None)
            result = run(
                opencode_compat.command(
                    data["opencode_version"],
                    host.command(sys.modules[__name__]),
                    arguments,
                    server=endpoint["url"],
                ),
                env={**env, "OPENCODE_PASSWORD": endpoint["password"]},
                cwd=cwd,
                stdin=subprocess.DEVNULL,
                capture=True,
                timeout=timeout,
                action_deadline=deadline,
                **{**audited_options, "private": True},
            )
            if result.returncode != 0:
                raise BoxError("The pinned native host history operation failed.")
            return result
    except history_overlap_writer.WriterRefusal as error:
        if (
            error.category == "deadline"
            and not error.history_destination_cleanup_failed
        ):
            raise history_recovery.RecoveryError("deadline") from None
        raise


_DEFAULT_RUN_HOST_ARCHIVE = _run_host_archive


def guard_host_archive_children(path, data, ident):
    """Native delete is recursive, even across children not owned by oc-box."""
    result = _run_host_archive(
        path,
        data,
        "api",
        "get",
        "/api/session?parentID=" + ident + "&limit=1",
        private=True,
    )
    response = json.loads(result.stdout)
    if (
        not isinstance(response, dict)
        or not isinstance(response.get("data"), list)
        or not isinstance(response.get("cursor"), dict)
        or (not response["data"] and response["cursor"].get("next") is not None)
    ):
        raise BoxError("Invalid host archive child inventory; no archive was replaced.")
    if response["data"]:
        raise BoxError(
            "Host archive has linked child sessions; refusing recursive replacement. "
            "Container history and host conversations are retained."
        )


_DEFAULT_GUARD_HOST_ARCHIVE_CHILDREN = guard_host_archive_children


def verify_host_archive(path, data, archived, *, timeout=60):
    """A successful native CLI import may be a conflict/no-op, not an update."""
    ident = archived["info"]["id"]
    run_options = {"private": True}
    if timeout != 60:
        run_options["timeout"] = timeout
    result = _run_host_archive(
        path,
        data,
        "--pure",
        "export",
        ident,
        **run_options,
    )
    if _GUARDED_PURGE_HISTORY.get() is None:
        _verify_host_projection(path, archived, json.loads(result.stdout))
        return
    # All guarded purge readbacks use the same stricter projection: unchanged
    # checkpoints, the old copy before replacement, and post-import verification.
    bridge = opencode_v2_io
    limit = bridge._PURGE_EXPORT_BODY_BYTES
    if len(result.stdout) > limit:
        raise bridge.FixedError(bridge.PURGE_TRANSCRIPT_LIMIT)
    raw = result.stdout.encode("utf-8")
    if len(raw) > limit:
        raise bridge.FixedError(bridge.PURGE_TRANSCRIPT_LIMIT)
    _verify_host_projection(
        path, archived, bridge._purge_decode_json(raw), guarded_purge=True
    )


_DEFAULT_VERIFY_HOST_ARCHIVE = verify_host_archive


def _direct_host_archive_eligible(data):
    reader = history_reader.current()
    fence = history_recovery.FENCE.get()
    in_recovery = reader is not None or fence is not None
    if in_recovery:
        live = workspace_service.live_connection()
        if not _recovery_reader_eligible(
            data,
            reader,
            live,
            audited=getattr(reader, "audited_host", None) is not None,
            guarded_purge=_GUARDED_PURGE_HISTORY.get(),
        ):
            return False
    if (
        runtime_safeguard.current() is not None
        or _GUARDED_PURGE_HISTORY.get() is not None
        or run is not _DEFAULT_RUN
        or _run_host_archive is not _DEFAULT_RUN_HOST_ARCHIVE
        or guard_host_archive_children is not _DEFAULT_GUARD_HOST_ARCHIVE_CHILDREN
        or verify_host_archive is not _DEFAULT_VERIFY_HOST_ARCHIVE
    ):
        return False
    if __package__:
        from . import host_archive_service
    else:
        import host_archive_service
    return host_archive_service._can_pin_child()


@contextlib.contextmanager
def _acquired_host_archive_lock(*, deadline=None):
    """Acquire the host archive flock, mapping only lock-acquisition OSError."""
    if __package__:
        from . import live_history_sync
    else:
        import live_history_sync
    lock_kwargs = {"blocking": True}
    if deadline is not None:
        lock_kwargs["deadline"] = deadline
    cm = live_history_sync.host_archive_lock(state_root(), **lock_kwargs)
    try:
        acquired = cm.__enter__()
    except OSError:
        raise BoxError(
            "Cannot acquire host archive lock; history sync remains pending."
        ) from None
    if not acquired:
        cm.__exit__(None, None, None)
        if history_recovery.FENCE.get() is not None:
            raise history_recovery.RecoveryError("deadline")
        raise BoxError(
            "Cannot acquire host archive lock; history sync remains pending."
        )
    try:
        yield
    finally:
        cm.__exit__(None, None, None)


def _record_mutated_direct_archive_failure(
    path, state, ident, archive_id, *, recovery_fenced
):
    """Durably record host ownership and clear stale checkpoints after mutated write failure."""
    if not isinstance(state, dict) or ident is None:
        return
    state.setdefault("host_sessions", {})[ident] = archive_id
    if isinstance(state.get("synced"), dict):
        state["synced"].pop(ident, None)
    if isinstance(state.get("export_digests"), dict):
        state["export_digests"].pop(ident, None)
    if isinstance(state.get("db_hashes"), dict):
        state["db_hashes"].pop(ident, None)
    state.pop("db_snapshot_stamp", None)
    with contextlib.suppress(
        OSError,
        history_recovery.RecoveryError,
        workspace_control.ControlError,
    ):
        with history_recovery.admit() if recovery_fenced else contextlib.nullcontext():
            atomic_json(session_file(path), state)


def _archive_host_session_direct(
    path,
    data,
    archived,
    *,
    replace,
    state=None,
    ident=None,
    report=None,
    target=None,
):
    """Archive one V2 session via sequential S_write + fresh S_read stdio servers.

    Returns ``True`` when handled directly and verified by ``_verify_host_projection``,
    or ``False`` only on pre-mutation capability ``unsupported`` / ``oversize`` so
    older native releases or large transcripts fall back cleanly to the CLI path.
    """
    if __package__:
        from . import host_archive_service
    else:
        import host_archive_service

    executable = host_command(data)[0]
    recovery_fenced = history_recovery.FENCE.get() is not None
    env = None if recovery_fenced else private_host_env(path, data)
    cwd = path.parent / "controller"
    archive_id = archived["info"]["id"]
    direct_limit = host_archive_service.direct_archive_limit()
    direct_cap = max(0, direct_limit - 8192)
    target_size = None
    if target is not None:
        try:
            target_size = Path(target).stat().st_size
            # Private archive JSON uses indent=2 (~1.3x compact wire JSON); allow
            # up to 1.5x before pre-rejecting and let _encode_import_body enforce
            # the exact compact direct_archive_limit() pre-mutation.
            if target_size > int(direct_cap * 1.5):
                return False
        except OSError:
            target_size = None
    direct_fn = host_archive_service.archive_session_direct
    use_dict_fastpath = (
        target_size is not None
        and getattr(direct_fn, "__module__", "") == host_archive_service.__name__
    )
    payload_bytes = None
    if use_dict_fastpath:
        payload_len = target_size if target_size is not None else 0
    else:
        payload_bytes = json.dumps(archived, separators=(",", ":")).encode("utf-8")
        payload_len = len(payload_bytes)
        if payload_len > direct_cap:
            del payload_bytes
            return False
    version = data.get("opencode_version")
    live_active = workspace_service.live_connection() is not None
    expected_version = version if live_active else None
    write_timeout = host_archive_service.scaled_archive_timeout(payload_len)
    deadline = time.monotonic() + write_timeout
    gate_kwargs = {}
    captured_gate_exc = [None]
    lock_deadline = None
    if recovery_fenced:
        rem = history_recovery.remaining()
        if rem is None or rem <= 0:
            raise history_recovery.RecoveryError("deadline")
        deadline = min(deadline, time.monotonic() + float(rem))
        lock_deadline = deadline

        @contextlib.contextmanager
        def _capturing_admit():
            try:
                with history_recovery.admit():
                    yield
            except (
                history_recovery.RecoveryError,
                workspace_control.ControlError,
            ) as exc:
                if captured_gate_exc[0] is None:
                    captured_gate_exc[0] = exc
                raise

        write_completed = [False]

        def _before_readback():
            write_completed[0] = True
            return private_host_env(path, data)

        gate_kwargs["gate"] = _capturing_admit
        gate_kwargs["before_readback"] = _before_readback
    else:
        write_completed = [False]
    with _acquired_host_archive_lock(
        **({"deadline": lock_deadline} if lock_deadline is not None else {})
    ):
        if env is None:
            env = private_host_env(path, data)
        try:
            if use_dict_fastpath:
                readback = direct_fn(
                    executable,
                    env,
                    cwd,
                    archive_id,
                    payload_bytes=None,
                    archive_dict=archived,
                    replace=replace,
                    expected_version=expected_version,
                    fence_version=version,
                    deadline=deadline,
                    **gate_kwargs,
                )
            else:
                readback = direct_fn(
                    executable,
                    env,
                    cwd,
                    archive_id,
                    payload_bytes,
                    replace=replace,
                    expected_version=expected_version,
                    fence_version=version,
                    deadline=deadline,
                    **gate_kwargs,
                )
        except host_archive_service.DirectArchiveError as exc:
            if (
                exc.category in ("unsupported", "oversize")
                and not exc.mutated
                and not exc.history_destination_cleanup_failed
            ):
                return False
            if exc.mutated and state is not None and ident is not None:
                _record_mutated_direct_archive_failure(
                    path, state, ident, archive_id, recovery_fenced=recovery_fenced
                )
            if recovery_fenced and not exc.history_destination_cleanup_failed:
                if captured_gate_exc[0] is not None:
                    raise captured_gate_exc[0] from None
                if exc.category == "deadline":
                    raise history_recovery.RecoveryError("deadline") from None
            if exc.category == "child-sessions":
                error = BoxError(
                    "Host archive has linked child sessions; refusing recursive replacement. "
                    "Container history and host conversations are retained."
                )
            elif exc.category == "conflict":
                error = BoxError(
                    "Host archive verification failed; history sync remains pending."
                )
            else:
                error = BoxError(
                    "Host archive synchronization failed; history sync remains pending."
                )
            if exc.history_destination_cleanup_failed:
                error.history_destination_cleanup_failed = True
            raise error from None
        except BaseException as exc:
            if (
                (write_completed[0] or getattr(exc, "mutated", False))
                and state is not None
                and ident is not None
            ):
                _record_mutated_direct_archive_failure(
                    path, state, ident, archive_id, recovery_fenced=recovery_fenced
                )
            raise
        finally:
            del payload_bytes
    if report is not None:
        report.phase = "host archive verification"
    try:
        _verify_host_projection(path, archived, readback)
    except BaseException:
        if state is not None and ident is not None:
            _record_mutated_direct_archive_failure(
                path, state, ident, archive_id, recovery_fenced=recovery_fenced
            )
        raise
    return True


@contextlib.contextmanager
def _live_export_pass(data):
    """Hold one pass-local persistent container worker for live/recovery V2 sync_sessions."""
    live = workspace_service.live_connection()
    binding = _QUIET_SYNC_BINDING.get()
    quiet_source = workspace_service.quiet_history_source()
    reader = history_reader.current()
    guarded_purge = _GUARDED_PURGE_HISTORY.get()
    recovery_live = (
        reader is not None
        and run is _DEFAULT_RUN
        and _recovery_reader_eligible(
            data, reader, live, audited=False, guarded_purge=guarded_purge
        )
    )
    if not recovery_live and (
        live is None
        or live.get("workspace") != data.get("id")
        or opencode_compat.major(data.get("opencode_version", "1.0.0")) != 2
        or reader is not None
        or guarded_purge is not None
        or runtime_safeguard.current() is not None
        or history_recovery.FENCE.get() is not None
        or run is not _DEFAULT_RUN
    ):
        yield
        return
    ordinary_live = (
        not recovery_live
        and workspace_service.live_worker_eligible(live)
        and binding is None
        and quiet_source is None
    )
    quiet_live = (
        not recovery_live
        and binding is not None
        and quiet_source is not None
        and quiet_source.exact
        and binding.start_verified
        and data.get("container") == binding.container
        and isinstance(quiet_source.child, _SUBPROCESS_POPEN)
    )
    if not ordinary_live and not quiet_live and not recovery_live:
        yield
        return
    if __package__:
        from . import live_history_sync
    else:
        import live_history_sync

    if recovery_live:
        rem = float(reader.remaining())
        if rem <= 0:
            raise history_recovery.RecoveryError("deadline")
        command = reader.command(
            [
                "python3",
                "-I",
                "-S",
                "-B",
                "-c",
                live_history_sync.STDIN_BOOTSTRAP,
            ]
        )
        worker = live_history_sync.LiveExportWorker(
            {key: live[key] for key in ("url", "password")},
            container_project(data),
            data=data,
            command=command,
            command_env=command.environment,
            version=data.get("opencode_version"),
            worker_timeout=min(live_history_sync._MAX_WORKER_TIMEOUT, rem + 5.0),
            action_timeout=min(180.0, rem),
            startup_timeout=min(45.0, rem),
            gate=history_recovery.admit,
            spawn_options=getattr(command, "engine_spawn_options", None),
        )
    elif quiet_live:
        command = quiet_source.worker_command(data, live_history_sync.STDIN_BOOTSTRAP)
        worker = live_history_sync.LiveExportWorker(
            {key: live[key] for key in ("url", "password")},
            container_project(data),
            data=data,
            command=command,
            command_env=command.environment,
            version=data.get("opencode_version"),
        )
    else:
        worker = live_history_sync.LiveExportWorker(
            {key: live[key] for key in ("url", "password")},
            container_project(data),
            box=sys.modules[__name__],
            data=data,
            connection=live,
            version=data.get("opencode_version"),
        )
    token = _LIVE_EXPORT_WORKER.set(worker)
    caught = None
    try:
        try:
            worker.start()
        except live_history_sync.LiveWorkerError as exc:
            if (
                recovery_live
                and not exc.history_source_cleanup_failed
                and float(reader.remaining()) <= 0
            ):
                raise history_recovery.RecoveryError("deadline") from None
            error = BoxError(
                opencode_v2_io.HISTORY_TRANSPORT
                if exc.category == "transport"
                else "OpenCode 2.x history worker timed out."
                if exc.category == "timeout"
                else "OpenCode 2.x history worker failed."
            )
            if exc.category in ("timeout", "transport"):
                error.history_source_read_failed = True
            if exc.history_source_cleanup_failed:
                error.history_source_cleanup_failed = True
            raise error from None
        yield
    except BaseException as exc:
        caught = exc
        raise
    finally:
        _LIVE_EXPORT_WORKER.reset(token)
        try:
            worker.close()
        except BaseException as cleanup:
            if isinstance(cleanup, live_history_sync.LiveWorkerError):
                if caught is not None:
                    with contextlib.suppress(AttributeError, TypeError):
                        caught.history_source_cleanup_failed = True
                    if isinstance(caught, SystemExit) and caught.code in (None, 0):
                        caught.code = 1
                else:
                    cleanup_err = BoxError(
                        "OpenCode 2.x history worker cleanup could not be verified."
                    )
                    cleanup_err.history_source_cleanup_failed = True
                    raise cleanup_err from None
            else:
                if caught is not None:
                    with contextlib.suppress(AttributeError, TypeError):
                        caught.history_source_cleanup_failed = True
                    if isinstance(caught, SystemExit) and caught.code in (None, 0):
                        caught.code = 1
                with contextlib.suppress(AttributeError, TypeError):
                    cleanup.history_source_cleanup_failed = True
                if isinstance(cleanup, SystemExit) and cleanup.code in (None, 0):
                    cleanup.code = 1
                raise


def _verify_host_projection(path, archived, imported, *, guarded_purge=False):
    """Compare independent native readback without issuing a writer operation."""
    ident = archived["info"]["id"]
    validate_session_export(imported, ident)
    expected, actual = archived["info"], imported["info"]
    source_time = expected.get("time", {})
    idle = source_time.get("idle")
    # Native import preserves creation/archive/idle times, clips busy/viewed to
    # the idle boundary, and assigns a new updated time. Verify those semantics
    # rather than accepting stale metadata or demanding timestamp byte equality.
    expected_time = {
        "created": source_time.get("created"),
        "archived": source_time.get("archived"),
        "idle": idle,
        **{
            key: min(idle, source_time[key])
            if idle is not None and source_time.get(key) is not None
            else None
            for key in ("busy", "viewed")
        },
    }

    def fields(info, time, outcome):
        return {
            **{
                key: info.get(key)
                for key in ("title", "agent", "model", "cost", "tokens")
            },
            "time": time,
            "outcome": outcome,
        }

    def matches():
        expected_fields = fields(
            expected,
            expected_time,
            expected.get("outcome") if idle is not None else None,
        )
        actual_fields = fields(
            actual,
            {key: actual.get("time", {}).get(key) for key in expected_time},
            actual.get("outcome"),
        )
        expected_metadata, actual_metadata = (
            expected.get("metadata", {}),
            actual.get("metadata", {}),
        )
        if not guarded_purge:
            return (
                imported["messages"] == archived["messages"]
                and actual_metadata == expected_metadata
                and actual_fields == expected_fields
            )
        # Python's recursive equality accepts true == 1 and false == 0.
        # Commit to bounded, canonical JSON values instead, while still
        # allowing the native rebinding and timestamp normalization above.
        bridge = opencode_v2_io
        try:
            return (
                opencode_compat.native(imported)
                and bridge._purge_transcript_signature(ident, imported["messages"])
                == bridge._purge_transcript_signature(ident, archived["messages"])
                and bridge._purge_native_metadata({"metadata": actual_metadata})
                == bridge._purge_native_metadata({"metadata": expected_metadata})
                and bridge._purge_metadata_signature(actual_fields)
                == bridge._purge_metadata_signature(expected_fields)
            )
        except bridge.FixedError:
            return False

    if (
        opencode_compat.directory(imported) != str(path.parent / "controller")
        or any(key in actual for key in ("parentID", "permissions", "fork", "revert"))
        or not matches()
    ):
        raise BoxError(
            "Host archive verification failed; history sync remains pending."
        )


def _announce_history_synced(*, recovered=False):
    with contextlib.suppress(OSError, ValueError):
        startup_output.line(
            "Session history synced to your normal host OpenCode database"
            + (" using the post-stop fallback." if recovered else "."),
            flush=True,
        )


def _overlap_journal_profile(data):
    return "ordinary-create-" + str(data.get("opencode_version", "unknown"))


def _require_resolved_history_write(path, data):
    """Even serial sync may not overwrite or skip an uncertain host operation."""
    if __package__:
        from . import history_write_intent
    else:
        import history_write_intent
    try:
        found = False
        for name in (
            history_write_intent.PENDING_NAME,
            history_write_intent.RECEIPT_NAME,
        ):
            try:
                path.with_name(name).lstat()
            except FileNotFoundError:
                continue
            found = True
        if not found:
            return
        with history_write_intent.Journal(
            path, data["id"], profile=_overlap_journal_profile(data)
        ) as journal:
            if journal.load() is not None:
                error = BoxError(
                    "A previous host history write is unresolved; independent destination "
                    "verification is required before syncing. Existing history was retained."
                )
                error.history_write_intent_unresolved = True
                raise error
    except (OSError, KeyError, history_write_intent.JournalError):
        error = BoxError(
            "Cannot verify the previous host history write; no archive was synchronized."
        )
        error.history_write_intent_unresolved = True
        raise error from None


def sync_sessions(path, data, *, announce=True):
    if is_standalone(data):
        raise BoxError(
            "Standalone workspaces keep conversations inside the container volume and do not sync to host OpenCode."
        )
    started = time.monotonic()
    source_mode = (
        "post-stop-reader"
        if history_reader.current() is not None
        else "private-endpoint"
        if workspace_service.live_connection() is not None
        else "standalone"
    )
    counts = dict.fromkeys(
        ("sessions", "exported", "unchanged", "updated", "pending", "interrupted"), 0
    )
    timings = {}
    report = history_recovery.REPORT.get()
    reason = None
    if report is not None:
        report.phase = None
    try:
        _require_resolved_history_write(path, data)
        with (
            history_reader.export_pass(sys.modules[__name__], data),
            _live_export_pass(data),
        ):
            populated = _sync_sessions(
                path, data, started, source_mode, counts, timings=timings
            )
    except BaseException as exc:
        reason = _history_failure_reason(exc)
        if report is not None and reason == "cleanup-unverified":
            # Remember this before outer lease/stop cleanup can raise its own
            # exception. Reporting must not change which exception wins.
            report.reason = reason
        raise
    else:
        if report is not None:
            report.populated = populated
            report.omitted_interrupted_assistants = bool(counts["interrupted"])
    finally:
        if report is not None:
            report.verified |= bool(counts["unchanged"] or counts["updated"])
            report.pending_sessions = counts["pending"]
            report.updated_sessions = counts["updated"]
            report.unchanged_sessions = counts["unchanged"]
        metrics = {key: min(count, 9999) for key, count in counts.items()}
        for key, value in timings.items():
            if type(value) is int and value >= 0:
                metrics[key] = min(value, 9999999)
        lifecycle_output.record(
            "history.pass",
            level="debug",
            stage=source_mode,
            reason=history_recovery.journal_reason(reason),
            outcome="success" if reason is None else "failure",
            duration_ms=int(max(0, min(time.monotonic() - started, 9999)) * 1000),
            metrics=metrics,
        )
    if report is None and populated and announce and not lifecycle_output.concise():
        _announce_history_synced()


def _archive_matches_checkpoint(path, checkpoint, size):
    """Verify the owned file against the already encoded fresh archive."""

    def identity(info):
        return (
            info.st_dev,
            info.st_ino,
            info.st_uid,
            info.st_mode,
            info.st_nlink,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )

    try:
        before = path.lstat()
        if (
            not stat.S_ISREG(before.st_mode)
            or stat.S_IMODE(before.st_mode) != 0o600
            or before.st_uid != os.geteuid()
            or before.st_nlink != 1
            or before.st_size != size
        ):
            return False
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            original = identity(before)
            if identity(os.fstat(stream.fileno())) != original:
                return False
            existing, remaining = hashlib.sha256(), size
            while remaining:
                chunk = stream.read(min(remaining, 65536))
                if not chunk:
                    return False
                existing.update(chunk)
                remaining -= len(chunk)
            return (
                not stream.read(1)
                and existing.hexdigest() == checkpoint
                and identity(os.fstat(stream.fileno())) == original
                and identity(path.lstat()) == original
            )
    except OSError:
        return False


_HISTORY_ARCHIVE_BUFFER = 4 * 1024 * 1024


def _write_history_archive(
    path, archived, checkpoint, *, before_replace=None, publish_gate=None
):
    """Return the digest without replacing a verified unchanged private copy."""
    if not isinstance(checkpoint, str) and publish_gate is None:
        return atomic_json(path, archived, checksum=True)
    target = Path(path)
    digest, size, buffered = hashlib.sha256(), 0, []
    tmp = None
    stream = None
    try:
        for chunk in _json_byte_chunks(archived):
            digest.update(chunk)
            size += len(chunk)
            if stream is not None:
                stream.write(chunk)
            elif size > _HISTORY_ARCHIVE_BUFFER:
                # Spill large archives directly to a private staging file so we
                # never pay a second full encode pass while keeping RAM bounded.
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                candidate = target.with_name(
                    target.name + "." + uuid.uuid4().hex + ".tmp"
                )
                fd = os.open(
                    candidate,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o600,
                )
                tmp = candidate
                try:
                    os.fchmod(fd, 0o600)
                    stream = os.fdopen(fd, "wb", buffering=1024 * 1024)
                except BaseException:
                    os.close(fd)
                    raise
                stream.writelines(buffered)
                buffered = None
                stream.write(chunk)
            else:
                buffered.append(chunk)
        if stream is not None:
            stream.close()
            stream = None
        verified = digest.hexdigest()
        if verified == checkpoint and _archive_matches_checkpoint(
            target, verified, size
        ):
            return verified
        if before_replace is not None:
            before_replace()
        if tmp is not None:
            if publish_gate is None:
                tmp.replace(target)
            else:
                with publish_gate():
                    tmp.replace(target)
            tmp = None
            return verified
        with _atomic_json_file(target, binary=True, publish_gate=publish_gate) as out:
            out.writelines(buffered)
        return verified
    finally:
        if stream is not None:
            with contextlib.suppress(OSError):
                stream.close()
        if tmp is not None:
            with contextlib.suppress(OSError):
                tmp.unlink(missing_ok=True)


_PREFETCH_MAX_ARCHIVE_BYTES = 32 * 1024 * 1024
_PREFETCH_MAX_TOTAL_BYTES = 64 * 1024 * 1024
_PREFETCH_MIN_SESSIONS = 4
_PREFETCH_MAX_WORKERS = 3


def _select_quit_fastpath(
    data, worker, live, *, force_full_all, audited, guarded_purge
):
    """Select the highest verified V2 sync fast path without weakening integrity.

    Hierarchy:
    1. Future native server digest endpoint (capability hook; unused until
       upstream OpenCode ships a verified server-side digest contract).
    2. Pinned read-only SQLite ``db_session_hashes`` (ordinary clean Quit,
       verified quiet ``oc-box sync``, or non-audited post-stop ``history_recovery``).
    3. Checked HTTP ``export_digests`` (``if_not_match``).
    4. Full serial export.
    """
    reader = history_reader.current()
    use_digest = (
        opencode_compat.major(data.get("opencode_version", "1.0.0")) == 2
        and worker is not None
        and export_container_session is _DEFAULT_EXPORT_CONTAINER_SESSION
        and not audited
        and reader is None
        and guarded_purge is None
        and history_recovery.FENCE.get() is None
        and runtime_safeguard.current() is None
    )
    ordinary_db_hash = (
        use_digest
        and not force_full_all
        and refresh_sessions is _DEFAULT_REFRESH_SESSIONS
        and live is not None
        and live.get("workspace") == data.get("id")
        and live is _QUIT_EXPORT_CONNECTION.get()
        and _QUIET_SYNC_BINDING.get() is None
        and workspace_service.quiet_history_source() is None
        and callable(getattr(worker, "db_session_hashes", None))
    )
    quiet_sync_db_hash = (
        use_digest
        and not force_full_all
        and refresh_sessions is _DEFAULT_REFRESH_SESSIONS
        and _quiet_sync_source_eligible(
            data, worker, live, audited=audited, guarded_purge=guarded_purge
        )
    )
    recovery_db_hash = (
        not force_full_all
        and run is _DEFAULT_RUN
        and refresh_sessions is _DEFAULT_REFRESH_SESSIONS
        and export_container_session is _DEFAULT_EXPORT_CONTAINER_SESSION
        and _recovery_reader_eligible(
            data, reader, live, audited=audited, guarded_purge=guarded_purge
        )
    )
    if ordinary_db_hash or quiet_sync_db_hash:
        return "db-hashes", True, True
    if recovery_db_hash:
        return "db-hashes", worker is not None, True
    if use_digest:
        return "export-digests", True, False
    return "full", False, False


def _prefetch_small_exports(data, live, items):
    """Concurrently prefetch read-only checked exports for small missed sessions."""
    if len(items) < _PREFETCH_MIN_SESSIONS:
        return {}
    if __package__:
        from . import live_history_sync
    else:
        import live_history_sync
    import concurrent.futures
    import contextvars
    import queue

    worker_count = min(_PREFETCH_MAX_WORKERS, max(1, len(items) // 2))
    endpoint = {key: live[key] for key in ("url", "password")}
    directory = container_project(data)
    version = data.get("opencode_version")
    work_queue = queue.Queue()
    for entry in items:
        work_queue.put(entry)
    results = {}
    results_lock = threading.Lock()
    total_prefetched_bytes = [0]
    abort_event = threading.Event()

    def _run_worker():
        aux = live_history_sync.LiveExportWorker(
            endpoint,
            directory,
            box=sys.modules[__name__],
            data=data,
            connection=live,
            version=version,
            abort_event=abort_event,
        )
        try:
            aux.start()
        except Exception:
            # Propagate cleanup failure if aux.close() cannot verify retirement.
            aux.close()
            return
        try:
            while not abort_event.is_set():
                try:
                    ident, if_not_match = work_queue.get_nowait()
                except queue.Empty:
                    return
                try:
                    body, sha256, unchanged, interrupted = aux.export_checked(
                        ident,
                        wire=True,
                        if_not_match=if_not_match,
                        timeout=180,
                    )
                except live_history_sync.LiveWorkerError:
                    # Fall back to the primary worker on main thread so all
                    # pending/transport/retry semantics stay authoritative.
                    return
                if unchanged:
                    if if_not_match is None or sha256 != if_not_match:
                        return
                    outcome = ("unchanged", sha256, bool(interrupted))
                    with results_lock:
                        results[ident] = outcome
                else:
                    body_len = len(body) if isinstance(body, (bytes, bytearray)) else 0
                    if body_len <= 0 or body_len > _PREFETCH_MAX_ARCHIVE_BYTES:
                        continue
                    with results_lock:
                        if (
                            total_prefetched_bytes[0] + body_len
                            > _PREFETCH_MAX_TOTAL_BYTES
                        ):
                            return
                        total_prefetched_bytes[0] += body_len
                    try:
                        decoded = json.loads(body)
                        if not isinstance(decoded, dict) or set(decoded) != {"data"}:
                            return
                        exported = decoded["data"]
                        validate_session_export(exported, ident)
                        if opencode_compat.directory(exported) != directory:
                            return
                    except Exception:
                        return
                    outcome = ("exported", exported, sha256, bool(interrupted))
                    with results_lock:
                        results[ident] = outcome
        finally:
            aux.close()

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=worker_count, thread_name_prefix="oc-box-export-prefetch"
    ) as pool:
        cleanup_err = None
        try:
            futs = [
                pool.submit(contextvars.copy_context().run, _run_worker)
                for _ in range(worker_count)
            ]
            for fut in futs:
                try:
                    fut.result()
                except live_history_sync.LiveWorkerError as exc:
                    if exc.history_source_cleanup_failed and cleanup_err is None:
                        cleanup_err = exc
        except BaseException:
            abort_event.set()
            raise
        if cleanup_err is not None:
            error = BoxError(
                "OpenCode 2.x history worker cleanup could not be verified."
            )
            error.history_source_cleanup_failed = True
            raise error from None
    return results


def _sync_sessions(path, data, started, source_mode, counts, *, timings=None):
    report = history_recovery.REPORT.get()
    if report is not None:
        report.phase = "source inventory"
    detailed = not lifecycle_output.concise()
    phase = time.monotonic()
    guarded_purge = _GUARDED_PURGE_HISTORY.get()
    audited = getattr(history_reader.current(), "audited_host", None) is not None
    recovery_fenced = history_recovery.FENCE.get() is not None
    worker = _LIVE_EXPORT_WORKER.get()
    live = workspace_service.live_connection()
    raw_force_full = _QUIT_FORCE_FULL_SESSIONS.get()
    force_full_all = raw_force_full is _QUIT_FORCE_ALL
    raw_force_reimport = _QUIT_FORCE_REIMPORT_SESSIONS.get()
    force_reimport = (
        frozenset(sid for sid in raw_force_reimport if valid_session_id(sid))
        if isinstance(raw_force_reimport, (set, frozenset, list, tuple))
        else frozenset()
    )
    force_full = (
        frozenset(raw_force_full)
        if isinstance(raw_force_full, (set, frozenset, list, tuple))
        else frozenset()
    ) | force_reimport
    fastpath_mode, use_digest_fastpath, use_db_hash_fastpath = _select_quit_fastpath(
        data,
        worker,
        live,
        force_full_all=force_full_all,
        audited=audited,
        guarded_purge=guarded_purge,
    )
    inventory_seconds = 0.0
    db_hash_seconds = 0.0
    archive_check_seconds = 0.0
    export_seconds = 0.0
    source_seconds = 0.0
    archive_seconds = 0.0
    destination_seconds = 0.0
    db_fastpath_hits = 0
    pass_pending_reasons = {}

    def _record_timings():
        if isinstance(timings, dict):
            timings["inventory_ms"] = int(max(0.0, inventory_seconds) * 1000)
            timings["db_hash_ms"] = int(max(0.0, db_hash_seconds) * 1000)
            timings["archive_check_ms"] = int(max(0.0, archive_check_seconds) * 1000)
            timings["export_ms"] = int(max(0.0, export_seconds) * 1000)
            timings["archive_ms"] = int(max(0.0, archive_seconds) * 1000)
            timings["destination_ms"] = int(max(0.0, destination_seconds) * 1000)
            timings["db_fastpath_hits"] = min(max(0, int(db_fastpath_hits)), 9999)
            for p_reason, p_count in pass_pending_reasons.items():
                if p_reason in opencode_v2_io.PENDING_REASONS and p_count > 0:
                    metric_key = "pending_" + p_reason.replace("-", "_")
                    timings[metric_key] = min(max(0, int(p_count)), 9999)

    try:
        inventory_items = [] if use_db_hash_fastpath else None
        state = (
            guarded_purge.inventory(path, data)
            if guarded_purge is not None
            else refresh_sessions(path, data, _inventory_out=inventory_items)
            if inventory_items is not None
            else refresh_sessions(path, data)
        )
        inventory_by_sid = (
            {
                item["id"]: _inventory_item_sha256(item)
                for item in inventory_items
                if isinstance(item, dict) and valid_session_id(item.get("id"))
            }
            if inventory_items is not None
            else None
        )
        inventory_seconds = time.monotonic() - phase
        counts["sessions"] = len(state.get("sessions", []))
        archives = path.parent / "history"
        archives.mkdir(exist_ok=True, mode=0o700)
        pending = []

        @contextlib.contextmanager
        def publish_archive():
            private_host_env(path, data)
            with history_recovery.admit():
                yield

        pending_reasons = (
            {}
            if detailed
            and report is not None
            and report.manual
            and not report.recovery_attempted
            else None
        )
        digests_seeded = False
        db_snapshot = None
        db_ineligible = frozenset()
        db_fastpath_reason = None
        verified_archives = {}
        verified_archive_keys = {}
        if use_db_hash_fastpath and state.get("sessions"):
            candidates = {}
            archive_jobs = {}
            export_digests_map = state.get("export_digests")
            synced_map = state.get("synced", {})
            host_sessions_map = state.get("host_sessions", {})
            for sid in state.get("sessions", []):
                if not valid_session_id(sid):
                    continue
                if sid not in force_full:
                    cand = _db_hash_candidate(state, sid, archives, inventory_by_sid)
                    if cand is not None:
                        candidates[sid] = cand
                        archive_jobs.setdefault(
                            (cand[4], cand[1], cand[3]["size"]), None
                        )
                if sid not in force_reimport and isinstance(export_digests_map, dict):
                    ed_entry = export_digests_map.get(sid)
                    checkpoint = synced_map.get(sid)
                    host_id = host_sessions_map.get(sid)
                    if (
                        isinstance(ed_entry, dict)
                        and _valid_sha256(checkpoint)
                        and valid_session_id(host_id)
                        and _valid_sha256(ed_entry.get("sha256"))
                        and type(ed_entry.get("size")) is int
                        and ed_entry["size"] > 0
                        and ed_entry.get("ctx")
                        == _export_digest_context(data, sid, host_id, checkpoint)
                    ):
                        archive_jobs.setdefault(
                            (
                                archives / (host_id + ".json"),
                                checkpoint,
                                ed_entry["size"],
                            ),
                            None,
                        )
            eligible_stamp = (
                _eligible_db_snapshot_stamp(
                    data, state, list(state.get("sessions", []))
                )
                if not audited and guarded_purge is None
                else None
            )
            disk_state_hint = (
                eligible_stamp["disk_state_sha256"]
                if eligible_stamp is not None
                else None
            )
            db_phase = time.monotonic()
            if report is not None:
                report.phase = "source export"

            def _parse_db_snapshot(raw_snapshot):
                if (
                    isinstance(raw_snapshot, dict)
                    and raw_snapshot.get("ok") is True
                    and raw_snapshot.get("available") is True
                    and raw_snapshot.get("disk_unchanged") is True
                    and eligible_stamp is not None
                    and raw_snapshot.get("disk_state_sha256")
                    == eligible_stamp["disk_state_sha256"]
                ):
                    inelig = eligible_stamp["ineligible"]
                    db_hashes_map = state.get("db_hashes") or {}
                    rebuilt = {
                        sid: db_hashes_map[sid]["sha256"]
                        for sid in state.get("sessions", [])
                        if sid not in inelig
                        and isinstance(db_hashes_map.get(sid), dict)
                        and _valid_sha256(db_hashes_map[sid].get("sha256"))
                    }
                    return (
                        {
                            "ok": True,
                            "available": True,
                            "schema_sha256": eligible_stamp["schema_sha256"],
                            "hashes": rebuilt,
                            "ineligible": inelig,
                            "disk_state_sha256": eligible_stamp["disk_state_sha256"],
                        },
                        inelig,
                        None,
                    )
                if (
                    isinstance(raw_snapshot, dict)
                    and raw_snapshot.get("ok") is True
                    and raw_snapshot.get("available") is True
                    and _valid_sha256(raw_snapshot.get("schema_sha256"))
                    and isinstance(raw_snapshot.get("hashes"), dict)
                    and isinstance(raw_snapshot.get("ineligible"), list)
                ):
                    inelig = frozenset(raw_snapshot["ineligible"])
                    disk_sha = raw_snapshot.get("disk_state_sha256")
                    return (
                        {
                            "ok": True,
                            "available": True,
                            "schema_sha256": raw_snapshot["schema_sha256"],
                            "hashes": raw_snapshot["hashes"],
                            "ineligible": inelig,
                            **(
                                {"disk_state_sha256": disk_sha}
                                if _valid_sha256(disk_sha)
                                else {}
                            ),
                        },
                        inelig,
                        None,
                    )
                if __package__:
                    from . import live_history_sync
                else:
                    import live_history_sync
                reason = (
                    raw_snapshot.get("reason")
                    if isinstance(raw_snapshot, dict)
                    else None
                )
                if (
                    not isinstance(reason, str)
                    or reason not in live_history_sync.DB_HASH_UNAVAILABLE_REASONS
                ):
                    reason = "unavailable"
                return None, frozenset(), reason

            def _call_db_hashes():
                if __package__:
                    from . import live_history_sync
                else:
                    import live_history_sync

                def _invoke_db_hashes(target_worker, *, timeout):
                    if (
                        disk_state_hint is not None
                        and isinstance(
                            target_worker, live_history_sync.LiveExportWorker
                        )
                        and getattr(
                            getattr(target_worker, "db_session_hashes", None),
                            "__func__",
                            None,
                        )
                        is live_history_sync.LiveExportWorker.db_session_hashes
                    ):
                        return target_worker.db_session_hashes(
                            timeout=timeout,
                            if_unchanged_disk_state=disk_state_hint,
                        )
                    return target_worker.db_session_hashes(timeout=timeout)

                if worker is None:
                    reader = history_reader.current()
                    if not _recovery_reader_eligible(
                        data, reader, live, audited=audited, guarded_purge=guarded_purge
                    ):
                        return None
                    rem = float(reader.remaining())
                    if rem <= 0:
                        raise history_recovery.RecoveryError("deadline")
                    reader_timeout = min(60.0, rem)
                    call_deadline = time.monotonic() + reader_timeout
                    cmd = reader.command(
                        [
                            "python3",
                            "-I",
                            "-S",
                            "-B",
                            "-c",
                            live_history_sync.STDIN_BOOTSTRAP,
                        ]
                    )
                    reader_worker = live_history_sync.LiveExportWorker(
                        {key: live[key] for key in ("url", "password")},
                        container_project(data),
                        data=data,
                        command=cmd,
                        command_env=cmd.environment,
                        version=data.get("opencode_version"),
                        worker_timeout=min(120.0, reader_timeout + 5.0),
                        action_timeout=reader_timeout,
                        startup_timeout=min(30.0, reader_timeout),
                        gate=history_recovery.admit,
                        spawn_options=getattr(cmd, "engine_spawn_options", None),
                    )
                    active_exc = None
                    try:
                        reader_worker.start()
                        left = min(
                            call_deadline - time.monotonic(), float(reader.remaining())
                        )
                        if left <= 0:
                            raise history_recovery.RecoveryError("deadline")
                        result = _invoke_db_hashes(reader_worker, timeout=left)
                        if float(reader.remaining()) <= 0:
                            raise history_recovery.RecoveryError("deadline")
                        return result
                    except live_history_sync.LiveWorkerError as exc:
                        if exc.history_source_cleanup_failed:
                            error = BoxError(
                                "OpenCode 2.x history worker cleanup could not be verified."
                            )
                            error.history_source_cleanup_failed = True
                            active_exc = error
                            raise error from None
                        if float(reader.remaining()) <= 0:
                            err = history_recovery.RecoveryError("deadline")
                            active_exc = err
                            raise err from None
                        return None
                    except BaseException as exc:
                        active_exc = exc
                        raise
                    finally:
                        try:
                            reader_worker.close()
                        except live_history_sync.LiveWorkerError as exc:
                            if exc.history_source_cleanup_failed:
                                if active_exc is not None:
                                    with contextlib.suppress(AttributeError, TypeError):
                                        active_exc.history_source_cleanup_failed = True
                                else:
                                    error = BoxError(
                                        "OpenCode 2.x history worker cleanup could not be verified."
                                    )
                                    error.history_source_cleanup_failed = True
                                    raise error from None
                reader = history_reader.current()
                if worker is not None and reader is not None:
                    if not _recovery_reader_eligible(
                        data, reader, live, audited=audited, guarded_purge=guarded_purge
                    ):
                        return None
                    rem = float(reader.remaining())
                    if rem <= 0:
                        raise history_recovery.RecoveryError("deadline")
                    try:
                        raw_snapshot = _invoke_db_hashes(worker, timeout=min(60.0, rem))
                    except live_history_sync.LiveWorkerError as exc:
                        if (
                            not exc.history_source_cleanup_failed
                            and float(reader.remaining()) <= 0
                        ):
                            raise history_recovery.RecoveryError("deadline") from None
                        text = (
                            opencode_v2_io.HISTORY_TRANSPORT
                            if exc.category == "transport"
                            else "OpenCode 2.x history worker timed out."
                            if exc.category == "timeout"
                            else "OpenCode 2.x history worker failed."
                        )
                        error = BoxError(text)
                        if exc.category in ("timeout", "transport"):
                            error.history_source_read_failed = True
                        if exc.history_source_cleanup_failed:
                            error.history_source_cleanup_failed = True
                        raise error from None
                    if float(reader.remaining()) <= 0:
                        raise history_recovery.RecoveryError("deadline")
                    if getattr(worker, "_failed", False) is True:
                        raise BoxError("OpenCode 2.x history worker failed.")
                    return raw_snapshot
                for attempt in range(2):
                    try:
                        raw_snapshot = _invoke_db_hashes(worker, timeout=60.0)
                    except live_history_sync.LiveWorkerError as exc:
                        text = (
                            opencode_v2_io.HISTORY_TRANSPORT
                            if exc.category == "transport"
                            else "OpenCode 2.x history worker timed out."
                            if exc.category == "timeout"
                            else "OpenCode 2.x history worker failed."
                        )
                        error = BoxError(text)
                        if exc.category in ("timeout", "transport"):
                            error.history_source_read_failed = True
                        if exc.history_source_cleanup_failed:
                            error.history_source_cleanup_failed = True
                        raise error from None
                    if getattr(worker, "_failed", False) is True:
                        raise BoxError("OpenCode 2.x history worker failed.")
                    if (
                        attempt == 0
                        and isinstance(raw_snapshot, dict)
                        and raw_snapshot.get("ok") is True
                        and raw_snapshot.get("available") is False
                        and raw_snapshot.get("reason")
                        in ("pre-mid-mismatch", "mid-post-mismatch")
                    ):
                        time.sleep(0.2)
                        continue
                    return raw_snapshot

            if archive_jobs:
                import concurrent.futures

                max_workers = min(8, max(1, os.cpu_count() or 4), len(archive_jobs))
                arch_started = time.monotonic()

                def _timed_archive_check(key):
                    ok = bool(_archive_matches_checkpoint(*key))
                    return ok, time.monotonic()

                with concurrent.futures.ThreadPoolExecutor(
                    max_workers=max_workers, thread_name_prefix="oc-box-archive-check"
                ) as pool:
                    futures = {
                        key: pool.submit(_timed_archive_check, key)
                        for key in archive_jobs
                    }
                    db_started = time.monotonic()
                    try:
                        raw_snapshot = _call_db_hashes()
                    except BaseException:
                        for fut in futures.values():
                            fut.cancel()
                        raise
                    db_hash_seconds = time.monotonic() - db_started
                    db_snapshot, db_ineligible, db_fastpath_reason = _parse_db_snapshot(
                        raw_snapshot
                    )
                    arch_finished = arch_started
                    if db_snapshot is None and not use_digest_fastpath:
                        for fut in futures.values():
                            fut.cancel()
                    else:
                        for key, fut in futures.items():
                            try:
                                ok, ended = fut.result()
                                verified_archive_keys[key] = ok
                                if ended > arch_finished:
                                    arch_finished = ended
                            except Exception:
                                verified_archive_keys[key] = False
                    archive_check_seconds = max(0.0, arch_finished - arch_started)
                    for sid, cand in candidates.items():
                        verified_archives[sid] = bool(
                            verified_archive_keys.get(
                                (cand[4], cand[1], cand[3]["size"]), False
                            )
                        )
            else:
                db_started = time.monotonic()
                raw_snapshot = _call_db_hashes()
                db_hash_seconds = time.monotonic() - db_started
                db_snapshot, db_ineligible, db_fastpath_reason = _parse_db_snapshot(
                    raw_snapshot
                )
            source_seconds += time.monotonic() - db_phase
        elif use_digest_fastpath and state.get("sessions"):
            archive_jobs = {}
            export_digests_map = state.get("export_digests")
            synced_map = state.get("synced", {})
            host_sessions_map = state.get("host_sessions", {})
            if isinstance(export_digests_map, dict):
                for sid in state.get("sessions", []):
                    if not valid_session_id(sid) or sid in force_reimport:
                        continue
                    ed_entry = export_digests_map.get(sid)
                    checkpoint = synced_map.get(sid)
                    host_id = host_sessions_map.get(sid)
                    if (
                        isinstance(ed_entry, dict)
                        and _valid_sha256(checkpoint)
                        and valid_session_id(host_id)
                        and _valid_sha256(ed_entry.get("sha256"))
                        and type(ed_entry.get("size")) is int
                        and ed_entry["size"] > 0
                        and ed_entry.get("ctx")
                        == _export_digest_context(data, sid, host_id, checkpoint)
                    ):
                        archive_jobs.setdefault(
                            (
                                archives / (host_id + ".json"),
                                checkpoint,
                                ed_entry["size"],
                            ),
                            None,
                        )
            if archive_jobs:
                import concurrent.futures

                if report is not None:
                    report.phase = "source export"
                max_workers = min(8, max(1, os.cpu_count() or 4), len(archive_jobs))
                arch_started = time.monotonic()

                def _timed_ed_archive_check(key):
                    ok = bool(_archive_matches_checkpoint(*key))
                    return ok, time.monotonic()

                with concurrent.futures.ThreadPoolExecutor(
                    max_workers=max_workers, thread_name_prefix="oc-box-archive-check"
                ) as pool:
                    futures = {
                        key: pool.submit(_timed_ed_archive_check, key)
                        for key in archive_jobs
                    }
                    arch_finished = arch_started
                    try:
                        for key, fut in futures.items():
                            try:
                                ok, ended = fut.result()
                                verified_archive_keys[key] = ok
                                if ended > arch_finished:
                                    arch_finished = ended
                            except Exception:
                                verified_archive_keys[key] = False
                    except BaseException:
                        for fut in futures.values():
                            fut.cancel()
                        raise
                archive_check_seconds = max(0.0, arch_finished - arch_started)
                source_seconds += time.monotonic() - arch_started

        def _update_db_hash(sid, host_id, checkpoint, target, *, interrupted, updated):
            nonlocal digests_seeded
            if (
                db_snapshot is not None
                and not audited
                and guarded_purge is None
                and sid not in db_ineligible
                and sid in db_snapshot["hashes"]
                and inventory_by_sid is not None
                and sid in inventory_by_sid
            ):
                db_entry = _db_hash_entry(
                    data,
                    sid,
                    host_id,
                    checkpoint,
                    db_snapshot["hashes"][sid],
                    db_snapshot["schema_sha256"],
                    inventory_by_sid[sid],
                    target,
                    interrupted=bool(interrupted),
                )
                if db_entry is not None:
                    existing_db = state.get("db_hashes")
                    existing_entry = (
                        existing_db.get(sid) if isinstance(existing_db, dict) else None
                    )
                    if (
                        not _valid_db_hash_entry(existing_entry)
                        or existing_entry != db_entry
                    ):
                        if not isinstance(existing_db, dict):
                            state["db_hashes"] = {}
                        state["db_hashes"][sid] = db_entry
                        digests_seeded = True
                    return
            if updated or interrupted or (db_snapshot is not None):
                existing_db = state.get("db_hashes")
                if isinstance(existing_db, dict) and sid in existing_db:
                    existing_db.pop(sid, None)
                    digests_seeded = True

        prefetched_exports = {}
        if (
            fastpath_mode in ("db-hashes", "export-digests")
            and worker is not None
            and not getattr(worker, "_local", False)
            and getattr(worker, "_box", None) is not None
            and live is not None
            and live.get("workspace") == data.get("id")
            and guarded_purge is None
            and not audited
            and history_reader.current() is None
            and history_recovery.FENCE.get() is None
            and _QUIET_SYNC_BINDING.get() is None
            and workspace_service.quiet_history_source() is None
            and runtime_safeguard.current() is None
            and run is _DEFAULT_RUN
            and export_container_session is _DEFAULT_EXPORT_CONTAINER_SESSION
            and state.get("sessions")
        ):
            small_missed = []
            ed_map = state.get("export_digests")
            host_map = state.get("host_sessions", {})
            for sid in state.get("sessions", []):
                if not valid_session_id(sid):
                    continue
                if db_snapshot is not None and _eligible_db_hash(
                    data,
                    state,
                    sid,
                    archives,
                    db_snapshot=db_snapshot,
                    inventory_by_sid=inventory_by_sid,
                    force_full=force_full,
                    verified_archives=verified_archives,
                ):
                    continue
                known_size = None
                if isinstance(ed_map, dict) and isinstance(ed_map.get(sid), dict):
                    sz = ed_map[sid].get("size")
                    if type(sz) is int and sz > 0:
                        known_size = sz
                if known_size is None:
                    hid = host_map.get(sid)
                    if valid_session_id(hid):
                        with contextlib.suppress(OSError):
                            known_size = (archives / (hid + ".json")).stat().st_size
                if known_size is not None and known_size <= _PREFETCH_MAX_ARCHIVE_BYTES:
                    inm = (
                        None
                        if sid in force_reimport
                        else _eligible_export_digest(
                            data,
                            state,
                            sid,
                            archives,
                            verified_archives=verified_archives,
                            verified_archive_keys=verified_archive_keys,
                        )
                    )
                    small_missed.append((sid, inm))
            if len(small_missed) >= _PREFETCH_MIN_SESSIONS:
                pf_started = time.monotonic()
                prefetched_exports = _prefetch_small_exports(data, live, small_missed)
                pf_elapsed = time.monotonic() - pf_started
                export_seconds += pf_elapsed
                source_seconds += pf_elapsed

        for ident in state.get("sessions", []):
            if not valid_session_id(ident):
                raise BoxError("Invalid stored session ID")
            if db_snapshot is not None and _eligible_db_hash(
                data,
                state,
                ident,
                archives,
                db_snapshot=db_snapshot,
                inventory_by_sid=inventory_by_sid,
                force_full=force_full,
                verified_archives=verified_archives,
            ):
                db_fastpath_hits += 1
                if (state.get("db_hashes") or {}).get(ident, {}).get(
                    "interrupted"
                ) is True:
                    counts["interrupted"] += 1
                counts["unchanged"] += 1
                continue
            phase = time.monotonic()
            if report is not None:
                report.phase = "source export"
            digest_out = {} if use_digest_fastpath else None
            prefetched = prefetched_exports.pop(ident, None)
            if prefetched is not None:
                if prefetched[0] == "unchanged":
                    digest_out["unchanged"] = True
                    digest_out["sha256"] = prefetched[1]
                    digest_out["interrupted"] = prefetched[2]
                    exported = None
                else:
                    exported = prefetched[1]
                    if _valid_sha256(prefetched[2]):
                        digest_out["sha256"] = prefetched[2]
            else:
                if_not_match = (
                    _eligible_export_digest(
                        data,
                        state,
                        ident,
                        archives,
                        verified_archives=verified_archives,
                        verified_archive_keys=verified_archive_keys,
                    )
                    if use_digest_fastpath and ident not in force_reimport
                    else None
                )
                try:
                    if use_digest_fastpath:
                        exported = export_container_session(
                            data,
                            ident,
                            if_not_match=if_not_match,
                            digest_out=digest_out,
                        )
                    else:
                        exported = export_container_session(data, ident)
                except HistoryPending as exc:
                    # Keep this session's last good archives and continue with the rest.
                    if (
                        not audited
                        and guarded_purge is None
                        and isinstance(state.get("db_hashes"), dict)
                        and ident in state["db_hashes"]
                    ):
                        state["db_hashes"].pop(ident, None)
                        digests_seeded = True
                    pending.append(str(exc))
                    reason = getattr(exc, "history_pending_reason", None)
                    if (
                        reason == "assistant-tail"
                        and re.fullmatch(
                            r"2\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)",
                            str(data.get("opencode_version") or ""),
                        )
                        is not None
                        and data.get("ready") is True
                        and report is not None
                        and (not report.manual or not report.recovery_attempted)
                        and runtime_safeguard.current() is None
                    ):
                        report.review_interrupted = True
                    normalized_reason = (
                        reason
                        if type(reason) is str
                        and reason in opencode_v2_io.PENDING_REASONS
                        else "unavailable"
                    )
                    pass_pending_reasons[normalized_reason] = (
                        pass_pending_reasons.get(normalized_reason, 0) + 1
                    )
                    if pending_reasons is not None:
                        pending_reasons[normalized_reason] = (
                            pending_reasons.get(normalized_reason, 0) + 1
                        )
                    counts["pending"] += 1
                    continue
                finally:
                    dt = time.monotonic() - phase
                    export_seconds += dt
                    source_seconds += dt
            counts["exported"] += 1
            if digest_out is not None and digest_out.get("unchanged") is True:
                was_interrupted = bool(digest_out.get("interrupted"))
                counts["interrupted"] += was_interrupted
                host_id = state.get("host_sessions", {}).get(ident)
                checkpoint = state.get("synced", {}).get(ident)
                if valid_session_id(host_id) and _valid_sha256(checkpoint):
                    _update_db_hash(
                        ident,
                        host_id,
                        checkpoint,
                        archives / (host_id + ".json"),
                        interrupted=was_interrupted,
                        updated=False,
                    )
                counts["unchanged"] += 1
                continue
            if guarded_purge is not None and opencode_v2_io.INTERRUPTED in exported:
                raise BoxError(
                    "Guarded purge cannot discard history omitted by native export."
                )
            exported_interrupted = bool(exported.get(opencode_v2_io.INTERRUPTED))
            counts["interrupted"] += exported_interrupted
            if report is not None:
                report.phase = "private archive"
            phase = time.monotonic()
            # This freshly decoded export is private to the synchronous archive
            # step; untouched payload fields need not be deep-copied.
            archived = archive_session(exported, data, copy_payload=False)
            del exported
            target = archives / (archived["info"]["id"] + ".json")
            checkpoint = state.setdefault("synced", {}).get(ident)
            if guarded_purge is not None:
                guarded_purge.check_archive(ident, archived, target, checkpoint, state)
            digest = _write_history_archive(
                target,
                archived,
                checkpoint,
                **(
                    {
                        "before_replace": lambda: guarded_purge.attest_replacement(
                            ident, target, checkpoint
                        )
                    }
                    if guarded_purge is not None and checkpoint is not None
                    else {"publish_gate": publish_archive}
                    if audited
                    else {}
                ),
            )
            now = time.monotonic()
            archive_seconds += now - phase
            phase = now
            if checkpoint == digest and ident not in force_reimport:
                if audited or guarded_purge is not None:
                    # A matching private JSON is not proof of the native host copy.
                    if report is not None:
                        report.phase = "host archive verification"
                    verify_host_archive(path, data, archived)
                if guarded_purge is not None:
                    guarded_purge.verified_archive(
                        ident, archived["info"]["id"], digest
                    )
                if (
                    digest_out is not None
                    and _valid_sha256(digest_out.get("sha256"))
                    and state.get("host_sessions", {}).get(ident)
                    == archived["info"]["id"]
                ):
                    entry = _export_digest_entry(
                        data,
                        ident,
                        archived["info"]["id"],
                        digest,
                        digest_out["sha256"],
                        target,
                    )
                    existing_digests = state.get("export_digests")
                    if entry is not None and (
                        not isinstance(existing_digests, dict)
                        or existing_digests.get(ident) != entry
                    ):
                        if not isinstance(existing_digests, dict):
                            state["export_digests"] = {}
                        state["export_digests"][ident] = entry
                        digests_seeded = True
                if (
                    not audited
                    and guarded_purge is None
                    and state.get("host_sessions", {}).get(ident)
                    == archived["info"]["id"]
                ):
                    _update_db_hash(
                        ident,
                        archived["info"]["id"],
                        digest,
                        target,
                        interrupted=exported_interrupted,
                        updated=False,
                    )
                counts["unchanged"] += 1
                continue
            if report is not None:
                report.phase = "host archive replacement"
            replace = ident in state.get("host_sessions", {}) or ident in force_reimport
            direct_handled = False
            if (
                opencode_compat.native(archived)
                and guarded_purge is None
                and not audited
                and _direct_host_archive_eligible(data)
            ):
                direct_handled = _archive_host_session_direct(
                    path,
                    data,
                    archived,
                    replace=replace,
                    state=state,
                    ident=ident,
                    report=report,
                    target=target,
                )
            if not direct_handled:
                fallback_timeout = 60
                if not audited and guarded_purge is None:
                    try:
                        target_size = target.stat().st_size
                    except OSError:
                        target_size = 0
                    if target_size > 16 * 1024 * 1024:
                        if __package__:
                            from . import host_archive_service
                        else:
                            import host_archive_service

                        fallback_timeout = host_archive_service.scaled_archive_timeout(
                            target_size
                        )
                serialize_fallback = (
                    opencode_compat.native(archived)
                    and guarded_purge is None
                    and not audited
                    and runtime_safeguard.current() is None
                    and run is _DEFAULT_RUN
                    and _run_host_archive is _DEFAULT_RUN_HOST_ARCHIVE
                )
                fallback_lock_deadline = None
                if serialize_fallback and recovery_fenced:
                    rem = history_recovery.remaining()
                    if rem is not None:
                        if rem <= 0:
                            raise history_recovery.RecoveryError("deadline")
                        fallback_lock_deadline = time.monotonic() + float(rem)
                fallback_lock = (
                    _acquired_host_archive_lock(
                        **(
                            {"deadline": fallback_lock_deadline}
                            if fallback_lock_deadline is not None
                            else {}
                        )
                    )
                    if serialize_fallback
                    else contextlib.nullcontext()
                )
                with fallback_lock:
                    if replace:
                        if guarded_purge is not None:
                            guarded_purge.attest_delete(ident, archived["info"]["id"])
                        elif opencode_compat.native(archived):
                            guard_host_archive_children(
                                path, data, archived["info"]["id"]
                            )
                        # Mainline import appends new messages but does not update existing
                        # parts or metadata. Replace only this namespaced archive copy.
                        _run_host_archive(
                            path,
                            data,
                            "--pure",
                            "session",
                            "delete",
                            archived["info"]["id"],
                            check=False,
                            **({"private": True} if guarded_purge is not None else {}),
                        )
                    _run_host_archive(
                        path,
                        data,
                        "--pure",
                        "import",
                        str(target),
                        **({"private": True} if guarded_purge is not None else {}),
                        **(
                            {"timeout": fallback_timeout}
                            if fallback_timeout != 60
                            else {}
                        ),
                    )
                    if opencode_compat.native(archived):
                        if report is not None:
                            report.phase = "host archive verification"
                        if fallback_timeout != 60:
                            verify_host_archive(
                                path, data, archived, timeout=fallback_timeout
                            )
                        else:
                            verify_host_archive(path, data, archived)
            if report is not None:
                report.phase = "verified checkpoint write"
            state["synced"][ident] = digest
            state.setdefault("host_sessions", {})[ident] = archived["info"]["id"]
            entry = None
            if (
                digest_out is not None
                and _valid_sha256(digest_out.get("sha256"))
                and not audited
                and guarded_purge is None
            ):
                entry = _export_digest_entry(
                    data,
                    ident,
                    archived["info"]["id"],
                    digest,
                    digest_out["sha256"],
                    target,
                )
            if entry is not None:
                if not isinstance(state.get("export_digests"), dict):
                    state["export_digests"] = {}
                state["export_digests"][ident] = entry
            elif isinstance(state.get("export_digests"), dict):
                state["export_digests"].pop(ident, None)
            if not audited and guarded_purge is None:
                _update_db_hash(
                    ident,
                    archived["info"]["id"],
                    digest,
                    target,
                    interrupted=exported_interrupted,
                    updated=True,
                )
            elif isinstance(state.get("db_hashes"), dict):
                state["db_hashes"].pop(ident, None)
            if (
                audited
                or guarded_purge is not None
                or db_snapshot is None
                or (
                    isinstance(state.get("db_snapshot_stamp"), dict)
                    and state["db_snapshot_stamp"].get("disk_state_sha256")
                    != db_snapshot.get("disk_state_sha256")
                )
            ):
                state.pop("db_snapshot_stamp", None)
            with history_recovery.admit() if audited else contextlib.nullcontext():
                atomic_json(session_file(path), state)
            digests_seeded = False
            if guarded_purge is not None:
                guarded_purge.verified_archive(ident, archived["info"]["id"], digest)
            counts["updated"] += 1
            destination_seconds += time.monotonic() - phase
        if (
            not audited
            and guarded_purge is None
            and not pending
            and db_snapshot is not None
            and _valid_sha256(db_snapshot.get("disk_state_sha256"))
            and state.get("sessions")
        ):
            cur_sids = list(state.get("sessions", []))
            db_h_map = state.get("db_hashes")
            stamp_inelig = sorted(
                (
                    db_ineligible
                    | {
                        sid
                        for sid in cur_sids
                        if not isinstance(db_h_map, dict)
                        or not _valid_db_hash_entry(db_h_map.get(sid))
                    }
                )
                & set(cur_sids)
            )
            hashes_commit = (
                _db_hashes_commitment(db_h_map, cur_sids, set(stamp_inelig))
                if isinstance(db_h_map, dict)
                else None
            )
            if hashes_commit is not None:
                new_stamp = {
                    "disk_state_sha256": db_snapshot["disk_state_sha256"],
                    "schema_sha256": db_snapshot["schema_sha256"],
                    "ctx": _db_snapshot_stamp_context(
                        data,
                        db_snapshot["disk_state_sha256"],
                        db_snapshot["schema_sha256"],
                        _inventory_sids_sha256(cur_sids),
                        stamp_inelig,
                        hashes_commit,
                    ),
                    "ineligible": stamp_inelig,
                }
                if state.get("db_snapshot_stamp") != new_stamp:
                    state["db_snapshot_stamp"] = new_stamp
                    digests_seeded = True
            elif "db_snapshot_stamp" in state:
                state.pop("db_snapshot_stamp", None)
                digests_seeded = True
        elif "db_snapshot_stamp" in state:
            state.pop("db_snapshot_stamp", None)
            if not audited and guarded_purge is None:
                digests_seeded = True
        if digests_seeded and not audited and guarded_purge is None:
            with (
                history_recovery.admit()
                if history_recovery.FENCE.get() is not None
                else contextlib.nullcontext()
            ):
                atomic_json(session_file(path), state)
        if detailed:
            if source_mode in ("private-endpoint", "post-stop-reader"):
                if not use_db_hash_fastpath:
                    db_fastpath_field = (
                        ", db_fastpath=off" if source_mode == "private-endpoint" else ""
                    )
                elif db_snapshot is not None:
                    db_fastpath_field = f", db_fastpath={db_fastpath_hits}"
                elif not state.get("sessions"):
                    db_fastpath_field = ", db_fastpath=0"
                else:
                    db_fastpath_field = (
                        f", db_fastpath=0({db_fastpath_reason or 'unavailable'})"
                    )
            else:
                db_fastpath_field = ""
            startup_output.line(
                f"oc-box: History sync summary: source={source_mode}, "
                f"sessions={counts['sessions']}, exported={counts['exported']}, "
                f"unchanged={counts['unchanged']}, updated={counts['updated']}, "
                f"pending={counts['pending']}{db_fastpath_field}, "
                f"elapsed={time.monotonic() - started:.1f}s.",
                flush=True,
            )
            startup_output.line(
                "oc-box: History phase timing: "
                f"inventory={inventory_seconds:.1f}s, exports={source_seconds:.1f}s, "
                f"private archives={archive_seconds:.1f}s, host verification and checkpoint={destination_seconds:.1f}s.",
                flush=True,
            )
        if counts["interrupted"] and not lifecycle_output.concise():
            startup_output.line(
                f"oc-box: {counts['interrupted']} session(s) contain interrupted unfinished assistant "
                "messages that native OpenCode omits from its export; their archives mirror "
                "that export and record the omitted count.",
                flush=True,
            )
        if pending:
            if pending_reasons:
                report.pending_reasons = pending_reasons
            raise HistoryPending(
                f"{len(pending)} session(s) not settled yet: "
                + "; ".join(dict.fromkeys(pending))
                + " Their last archives are retained and other sessions were synchronized."
            )
        return bool(state.get("sessions"))
    finally:
        _record_timings()


def _history_compatibility_refusal(error):
    reason = getattr(error, "history_compatibility_category", None)
    if history_recovery.compatibility_category(reason) is not None:
        return reason
    if isinstance(error, HistoryWaitTimeout):
        reason = error.recovery_reason
        if history_recovery.compatibility_category(reason) is not None:
            return reason
    return None


def _history_failure_reason(error):
    reader = getattr(error, "history_reader_category", None)
    if (
        getattr(error, "history_source_cleanup_failed", False)
        or getattr(error, "history_destination_cleanup_failed", False)
        or history_recovery.local_cleanup_unverified(error)
        or reader in ("cleanup-failed", "history-cleanup")
    ):
        return "cleanup-unverified"
    if isinstance(error, (KeyboardInterrupt, SystemExit)):
        return "cancelled"
    compatibility = history_recovery.compatibility_category(
        _history_compatibility_refusal(error)
    ) or history_recovery.compatibility_category(reader)
    if compatibility is not None:
        return compatibility
    if isinstance(error, HistoryWaitTimeout):
        return "timeout"
    if getattr(error, "history_write_intent_unresolved", False):
        return "destination-unverified"
    if getattr(error, "history_source_read_failed", False) is True:
        return "transport"
    if isinstance(error, HistoryPending):
        return "pending"
    return "sync-failed"


_HISTORY_FAILURE_DETAILS = {
    "cancelled": "the operation was interrupted",
    "pending": "some sessions were still unsettled",
    "schema": "the OpenCode compatibility contract was not recognized",
    "stop-requested": "a workspace stop was requested",
    "sync-failed": "verification did not finish",
    "transport": "the live history source connection did not finish",
    "timeout": "OpenCode activity did not settle",
    "snapshot-timeout": "the post-stop history copy reached its time limit",
    "destination-unverified": "an earlier host archive write could not be verified",
    "engine-unverified": "the local rootless Podman engine could not be verified",
    "migration-state": "the OpenCode store migration state could not be verified",
    "project-state": "an OpenCode project checkout could not be verified",
    "push-state": "the OpenCode store contains durable push state",
    "space-state": "the OpenCode store's space epoch could not be verified",
    "workspace-state": "the OpenCode store contains idle workspace suspension state",
    "unsupported-version": "this OpenCode version is not supported for post-stop recovery",
    "video-state": "the OpenCode store contains durable video state",
    "machine-state": "the OpenCode store contains paired-machine state",
    "blob-state": "the OpenCode blob store could not be shown safe from native cleanup",
    "host-service-state": "a host OpenCode service registration is present or could not be ruled out",
}
_HISTORY_PHASES = frozenset(
    (
        "waiting for native history",
        "source inventory",
        "source export",
        "private archive",
        "host archive replacement",
        "host archive verification",
        "verified checkpoint write",
    )
)
_HISTORY_SOURCE_INSPECT_FIRST = (
    "project-state",
    "migration-state",
    "push-state",
    "workspace-state",
    "database-schema",
    "space-schema",
    "space-state",
    "blob-schema",
)


def _report_history_result(report, *, recovered, error):
    """Emit the final archive outcome after required cleanup."""
    concise = lifecycle_output.concise()
    reason = report.reason
    source_refusal = getattr(error, "history_source_category", None)
    inspect_source = (
        report.manual
        and not report.recovery_attempted
        and source_refusal in _HISTORY_SOURCE_INSPECT_FIRST
    )
    interruption = " Interrupted work may be incomplete." if report.interrupted else ""
    cleared_note = (
        f" Cleared {report.orphaned_jobs_cleared} orphaned background job row(s) after shutdown."
        if report.orphaned_jobs_cleared > 0
        else ""
    )
    if reason == "cleanup-unverified":
        level, outcome = "error", "failure"
        retry = (
            "before any retry."
            if report.recovery_attempted
            or getattr(error, "history_write_intent_unresolved", False)
            else "before retrying with 'oc-box sync'."
        )
        message = (
            f"History sync cleanup could not be verified.{interruption} Container data retained. "
            "Inspect the workspace on the host " + retry
        )
    elif recovered:
        level, outcome, reason = "warn", "success", "interrupted"
        message = (
            "No history to sync. Interrupted work may be incomplete."
            if report.populated is False
            else "Persisted history synced. Earlier interrupted work may be incomplete."
            if report.manual
            else "Available history synced. Interrupted work may be incomplete."
        ) + cleared_note
    elif reason is not None:
        level = "warn" if report.verified or reason == "cancelled" else "error"
        outcome = (
            "cancelled" if reason in ("cancelled", "stop-requested") else "failure"
        )
        status = "History partially synced" if report.verified else "History not synced"
        detail = _HISTORY_FAILURE_DETAILS.get(reason, "verification did not finish")
        guidance = interruption
        quiet_refused = (
            reason == "sync-failed"
            and report.manual
            and isinstance(source_refusal, str)
            and source_refusal in opencode_v2_io.HISTORY_SOURCE_ERRORS
        )
        if reason == "sync-failed" and report.phase in _HISTORY_PHASES:
            guidance += f" Last phase: {report.phase}."
        if reason in ("schema", "unsupported-version"):
            guidance += (
                " Check for an oc-box update first; update OpenCode if necessary. "
                "Do not reset or downgrade workspace state."
            )
        if reason == "destination-unverified" or getattr(
            error, "history_write_intent_unresolved", False
        ):
            message = (
                f"{status}: {detail}.{guidance} "
                "The host archive outcome is unconfirmed. Container data retained; "
                "independently verify the destination before any retry."
            )
        elif quiet_refused:
            next_step = (
                "Inspect the native state before retrying."
                if inspect_source
                else "For a compatible stopped workspace, use 'oc-box sync --persisted'."
            )
            message = (
                f"{status}: the private history source refused ({source_refusal}). "
                f"Container data retained; standalone export was not retried.{cleared_note} {next_step}"
            )
        elif reason == "pending" and report.manual:
            if report.recovery_attempted:
                pending_guidance = (
                    "Repeating an unchanged sync cannot settle unfinished native history. "
                    "Use 'oc-box sync --persisted --lifecycle-diagnostics' "
                    "for the fixed source reason and timings."
                )
            else:
                pending_guidance = "Sync does not settle unfinished work. Resolve it in OpenCode before syncing again."
                if concise:
                    pending_guidance += " Use 'oc-box sync --lifecycle-diagnostics' for pending reasons and timings."
                elif report.pending_reasons:
                    details = "; ".join(
                        f"{opencode_v2_io.PENDING_REASONS[key]}: {count}"
                        for key, count in sorted(report.pending_reasons.items())
                    )
                    pending_guidance = f"Pending reasons: {details}. {pending_guidance}"
                if report.review_interrupted:
                    pending_guidance += (
                        " To review interrupted subagent runs, reopen this workspace and run "
                        "'oc-box sync --repair-interrupted' in a second host terminal."
                    )
            message = (
                f"{status}: {detail}.{guidance} "
                f"Newly verified: {report.updated_sessions}; "
                f"already checkpointed: {report.unchanged_sessions}; "
                f"pending: {report.pending_sessions}. "
                f"Container data and prior archives retained.{cleared_note} {pending_guidance}"
            )
        elif reason == "pending":
            pending_guidance = (
                "Sync does not settle unfinished work; resolve it in OpenCode."
            )
            if report.review_interrupted:
                if report.orphaned_jobs_checked:
                    pending_guidance += (
                        " To review interrupted subagent runs, reopen this workspace and run "
                        "'oc-box sync --repair-interrupted' in a second host terminal."
                    )
                else:
                    pending_guidance += (
                        " To review interrupted runs, reopen this workspace and run "
                        "'oc-box sync --repair-interrupted' in a second host terminal "
                        "(or run it while stopped to clear stale job rows)."
                    )
            counts_summary = (
                f" Pending: {report.pending_sessions}."
                if report.pending_sessions
                else ""
            )
            message = (
                f"{status}: {detail}.{guidance}{counts_summary} "
                f"Container data and prior archives retained.{cleared_note} {pending_guidance}"
            )
        elif report.manual and report.recovery_attempted:
            message = (
                f"{status}: {detail}.{guidance} "
                f"Container data retained; ordinary startup was not attempted.{cleared_note}"
            )
        else:
            message = (
                f"{status}: {detail}.{guidance} "
                f"Container data retained; retry with 'oc-box sync'.{cleared_note}"
            )
    elif report.populated is not None:
        level, outcome = "info", "success"
        reason = None if report.populated else "not-needed"
        message = "History synced." if report.populated else "No history to sync."
        if report.populated and report.omitted_interrupted_assistants:
            message += " Native export omitted interrupted assistant messages."
        message += cleared_note
    else:
        return
    lifecycle_output.record(
        "history.result",
        level=level,
        stage="history-recovery" if report.recovery_attempted else "history-sync",
        reason=history_recovery.journal_reason(reason),
        outcome=outcome,
    )
    if (
        concise
        or inspect_source
        or reason == "destination-unverified"
        or (report.manual and not report.recovery_attempted and reason == "pending")
    ):
        if error is not None:
            error.history_outcome_reported = True
        try:
            startup_output.line(
                message,
                file=sys.stdout if outcome == "success" else sys.stderr,
                flush=True,
            )
        except (OSError, ValueError):
            # A closed output stream cannot turn a verified sync into failure.
            return


def parse_jsonc(text):
    """Strip comments/trailing commas without altering quoted JSON strings."""
    tokens = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*[\s\S]*?\*/')
    clean = tokens.sub(lambda m: m[0] if m[0].startswith('"') else " ", text)
    strings_and_commas = re.compile(r'"(?:\\.|[^"\\])*"|,(\s*[}\]])')
    clean = strings_and_commas.sub(
        lambda m: m[0] if m[0].startswith('"') else m[1], clean
    )
    value = json.loads(clean)
    if not isinstance(value, dict):
        raise BoxError("OpenCode configuration must be a JSON object.")
    return value


@contextlib.contextmanager
def launch_credentials(data, args):
    """Resolve automatic credentials against this launch's native CLI major.

    Keep the probed version in ephemeral launch arguments, not credential
    metadata. An owning launch can nest this context without another unlock;
    attach and informational paths never enter it.
    """
    active = credentials.is_active(data)
    version = getattr(args, "_opencode_release", None)
    if not active and (
        "credentials" not in data
        or credentials.policy(data)["mode"] == "vault"
        or getattr(args, "no_vault", False)
    ):
        if version is None:
            with loading_stage("Checking OpenCode version", stage="version"):
                version = resolve_workspace_version(data, args)
            args._opencode_release = version
    try:
        if not active and (
            (version is not None and opencode_compat.major(version) == 2)
            or (
                not getattr(args, "no_vault", False)
                and credentials.policy(data, version=version)["vault"]
            )
        ):
            check_private_output()
        with credentials.unlocked(
            data, version=version, no_vault=getattr(args, "no_vault", False)
        ) as values:
            yield values
    finally:
        if not active and hasattr(args, "_opencode_release"):
            del args._opencode_release


def launch(path, data, args, *, image_preview_snapshot=None):
    # Keep plaintext values out of persisted workspace metadata, os.environ,
    # and informational/maintenance/sync invocations. Launch unlock is local.
    runtime_options = (
        {"image_preview_snapshot": image_preview_snapshot}
        if image_preview_snapshot is not None
        else {}
    )
    if getattr(args, "host_drop", None) is True or effective_host_clipboard(args):
        release = resolve_workspace_version(data, args)
        if getattr(args, "host_drop", None) is True:
            validate_host_drop(release)
        configure_host_clipboard(args, release)
        args._opencode_release = release
    try:
        if args.command == "sync":
            if getattr(args, "no_vault", False):
                raise BoxError("--no-vault is not a history-sync option.")
            return launch_environment(path, data, args, **runtime_options)
        with launch_credentials(data, args):
            return launch_environment(path, data, args, **runtime_options)
    except vault.VaultError as exc:
        raise BoxError(str(exc)) from exc


def _launch_persisted_sync(path, data, version):
    """Run exactly one verified snapshot; never fall back to ordinary startup."""
    if is_standalone(data):
        raise BoxError(
            "Standalone workspaces store conversations inside the container volume and do not sync to host OpenCode."
        )
    check_private_output()
    box = sys.modules[__name__]
    source = history_recovery.stopped_source(
        box, path, data, version, guarded=runtime_safeguard.current()
    )
    report = history_recovery.Report(
        attempted=True,
        recovery_attempted=True,
        manual=True,
    )
    token = history_recovery.REPORT.set(report)
    saved, error = False, None
    try:
        saved = history_recovery.recover(box, path, data, source, already_stopped=True)
    except BaseException as exc:
        error = exc
        if report.reason != "cleanup-unverified":
            report.reason = _history_failure_reason(exc)
        raise
    finally:
        history_recovery.REPORT.reset(token)
        _report_history_result(report, recovered=saved, error=error)
        if (
            error is not None
            and report.reason == "cleanup-unverified"
            and not lifecycle_output.concise()
        ):
            with contextlib.suppress(OSError, ValueError):
                startup_output.line(
                    "oc-box: Persisted history cleanup could not be verified. "
                    "Container data retained; inspect the workspace on the host before any retry.",
                    file=sys.stderr,
                    flush=True,
                )
    if saved and not lifecycle_output.concise():
        _announce_history_synced(recovered=True)
    return 0 if saved else 1


def _inspect_sync_container(data, container, *, resolve_name=False, engine_env=None):
    """Bounded local-engine observation; only initial admission resolves a name."""
    try:
        result = podman(
            "container",
            "inspect",
            container,
            capture=True,
            private=True,
            check=False,
            env=maintenance_host_env() if engine_env is None else engine_env,
            timeout=5,
        )
        if result.returncode or len(result.stdout) > 1024 * 1024:
            return None
        rows = json.loads(result.stdout)
        if not isinstance(rows, list) or len(rows) != 1:
            return None
        info = rows[0]
        if (
            isinstance(info, dict)
            and isinstance(info.get("Id"), str)
            and re.fullmatch(r"[a-f0-9]{64}", info["Id"])
            and (resolve_name or info["Id"] == container)
            and info.get("Config", {}).get("Labels", {}).get(LABEL) == data["id"]
        ):
            return info
    except (
        BoxError,
        OSError,
        ValueError,
        KeyError,
        AttributeError,
        subprocess.SubprocessError,
    ):
        return None
    return None


def _quiet_sync_mounts(data, info):
    mounts = info.get("Mounts") if isinstance(info, dict) else None
    host = info.get("HostConfig") if isinstance(info, dict) else None
    if (
        not isinstance(mounts, list)
        or len(mounts) != 2
        or not all(isinstance(item, dict) for item in mounts)
        or not isinstance(host, dict)
        or host.get("Devices") not in (None, [])
    ):
        return None
    project = container_project(data)
    if not any(
        item.get("Destination") == project
        and item.get("Source") == data["project"]
        and item.get("Type") == "bind"
        for item in mounts
    ):
        return None
    for item in mounts:
        source = item.get("Source")
        if (
            item.get("Destination") == data["home"]
            and item.get("Type") == "volume"
            and item.get("Name") == data["home_volume"]
            and isinstance(source, str)
            and source.startswith("/")
        ):
            return data["project"], project, source, data["home"]
    return None


def _workspace_mounts_verified(data, info):
    mounts = info.get("Mounts") if isinstance(info, dict) else None
    host_project = data.get("project") if isinstance(data, dict) else None
    home = data.get("home") if isinstance(data, dict) else None
    home_volume = data.get("home_volume") if isinstance(data, dict) else None
    if (
        not isinstance(mounts, list)
        or not all(isinstance(item, dict) for item in mounts)
        or not isinstance(host_project, str)
        or not host_project.startswith("/")
        or not isinstance(home, str)
        or not home.startswith("/")
        or not isinstance(home_volume, str)
        or not home_volume
    ):
        return False
    project = container_project(data)
    if not isinstance(project, str) or not project.startswith("/"):
        return False
    norm_project = os.path.normpath(project)
    norm_home = os.path.normpath(home)
    if norm_project == norm_home or norm_home == "/":
        return False
    if not data.get("podman_args") and len(mounts) != 2:
        return False
    project_matches = 0
    home_matches = 0
    home_prefix = norm_home + "/"
    for item in mounts:
        dest = item.get("Destination")
        if not isinstance(dest, str) or not dest.startswith("/"):
            return False
        norm_dest = os.path.normpath(dest)
        if norm_dest == norm_project:
            if item.get("Source") != host_project or item.get("Type") != "bind":
                return False
            project_matches += 1
        elif norm_dest == norm_home:
            source = item.get("Source")
            if (
                item.get("Type") != "volume"
                or item.get("Name") != home_volume
                or not isinstance(source, str)
                or not source.startswith("/")
            ):
                return False
            home_matches += 1
        elif norm_dest.startswith(home_prefix):
            return False
    return project_matches == 1 and home_matches == 1


_AUTO_CLEAR_SAFE_REASONS = frozenset((None, "pending", "timeout", "sync-failed"))


def _maybe_auto_clear_stopped_orphaned_jobs(
    path, data, report, *, version=None, owner=None, error=None
):
    """Best-effort post-stop cleanup of verified dead main.job rows (zero data loss)."""
    if (
        report is None
        or isinstance(error, (KeyboardInterrupt, SystemExit))
        or report.reason not in _AUTO_CLEAR_SAFE_REASONS
        or (report.manual and report.recovery_attempted)
        or runtime_safeguard.current() is not None
        or not isinstance(data, dict)
        or data.get("ready") is not True
        or data.get("restore_incomplete")
        or data.get("slot_volume")
    ):
        return
    if owner is not None:
        clients = getattr(owner, "clients", None)
        owner_child = getattr(owner, "child", None)
        owner_code = getattr(owner_child, "returncode", None) if owner_child else 0
        if (
            type(clients) is not int
            or clients != 0
            or type(owner_code) is not int
            or owner_code != 0
        ):
            return
    effective_version = version or data.get("opencode_version")
    try:
        if opencode_compat.major(str(effective_version or "")) != 2:
            return
    except ValueError:
        return
    exit_cancelled = (
        getattr(owner, "_exit_jobs_cancelled", 0) if owner is not None else 0
    )
    if not (
        report.recovery_attempted
        or report.reason == "pending"
        or report.interrupted
        or (type(exit_cancelled) is int and exit_cancelled > 0)
    ):
        return
    try:
        engine_env = None
        if data.get("devices"):
            engine_env = runtime_safeguard.client_engine(
                sys.modules[__name__], path, data
            )
        if __package__:
            from . import interrupted_repair_jobs
        else:
            import interrupted_repair_jobs
        outcome = interrupted_repair_jobs.auto_clear_stopped_orphaned_jobs(
            sys.modules[__name__],
            path,
            data,
            engine_env=engine_env,
            lock_held=True,
        )
    except (BoxError, OSError, ValueError, subprocess.SubprocessError):
        return
    if isinstance(outcome, dict) and outcome.get("ok") is True:
        cleared = outcome.get("cleared", 0)
        if type(cleared) is int and cleared > 0:
            report.orphaned_jobs_cleared = cleared
        remaining = outcome.get("remaining_orphans")
        if type(remaining) is int and remaining == 0:
            report.orphaned_jobs_checked = True


def _interrupted_repair_hint_stopped(data, initial_info):
    if runtime_safeguard.current() is not None or (
        isinstance(data, dict) and data.get("slot_volume")
    ):
        return False
    ident = initial_info.get("Id") if isinstance(initial_info, dict) else None
    if not isinstance(ident, str) or re.fullmatch(r"[a-f0-9]{64}", ident) is None:
        return False
    try:
        if isinstance(data, dict) and isinstance(data.get("id"), str):
            ws_path = state_root() / "workspaces" / data["id"] / "workspace.json"
            if (
                ws_path.exists()
                and runtime_safeguard.guard_stamp(sys.modules[__name__], ws_path)
                is not None
            ):
                return False
        final = _inspect_sync_container(data, ident)
        return (
            history_recovery.verified_container_state(final, running=False)
            and final["Id"] == ident
            and _workspace_mounts_verified(data, final)
        )
    except (BoxError, OSError, ValueError, KeyError):
        return False


def _capture_quiet_sync_binding(data):
    """Pin the original already-stopped resource before ordinary startup."""
    engine_env = maintenance_host_env()
    info = _inspect_sync_container(
        data, data["container"], resolve_name=True, engine_env=engine_env
    )
    if not history_recovery.verified_container_state(info, running=False):
        return None
    mounts = _quiet_sync_mounts(data, info)
    if mounts is None:
        return None
    return _QuietSyncBinding(info["Id"], mounts, engine_env)


def _verify_quiet_sync_source(data, binding):
    info = _inspect_sync_container(data, binding.container)
    if not history_recovery.verified_container_state(info, running=True):
        raise BoxError(
            "The original history source no longer has a verified running state."
        )
    try:
        # This observes a normally started workspace only. The legacy
        # entrypoint still cannot be used for a post-stop recovery restart.
        signature = history_recovery.live_attachment_mounts(
            sys.modules[__name__], data, info
        )
    except (history_recovery.RecoveryError, KeyError, TypeError):
        signature = None
    if signature != binding.mounts or _quiet_sync_mounts(data, info) != binding.mounts:
        raise BoxError(
            "The original history source resources changed; no alternate source was used."
        )


def _stop_quiet_sync_source(data):
    container = data["container"]
    info = _inspect_sync_container(data, container)
    if history_recovery.verified_container_state(info, running=False):
        return
    if not history_recovery.verified_container_state(info, running=True):
        raise BoxError(
            "The original history source container state could not be verified."
        )
    with _live_limit_transition_gate(data):
        podman(
            "stop",
            "--time",
            "10",
            container,
            capture=True,
            private=True,
            env=maintenance_host_env(),
            timeout=20,
        )
    info = _inspect_sync_container(data, container)
    if not history_recovery.verified_container_state(info, running=False):
        raise BoxError(
            "The original history source container stop could not be verified."
        )


def launch_environment(path, data, args, *, image_preview_snapshot=None):
    standalone = is_standalone(data)
    version = getattr(args, "_opencode_release", None)
    if version is None:
        with loading_stage("Checking OpenCode version", stage="version"):
            version = resolve_workspace_version(data, args)
    if standalone and args.command == "sync":
        raise BoxError(
            "Standalone workspaces store conversations inside the container volume and do not sync to host OpenCode. "
            "Use 'oc-box backup' to export this workspace."
        )
    if args.command == "sync" and getattr(args, "persisted", False):
        return _launch_persisted_sync(path, data, version)
    validate_host_file_open(args, version, data)
    if getattr(args, "host_drop", None) is True:
        validate_host_drop(version)
    configure_host_clipboard(args, version)
    if effective_image_preview(args):
        if args.command not in ("start", "reset"):
            raise BoxError(
                "--image-preview applies only to an owning start/reset TUI launch."
            )
        if opencode_compat.major(version) != 2:
            raise BoxError("--image-preview requires native OpenCode 2.x.")
        if image_preview_snapshot is None and not standalone:
            image_preview_snapshot = validate_image_preview(version)
    if opencode_compat.major(version) == 2 or credentials.has_unlocked_values():
        check_private_output()
    guarded = runtime_safeguard.current()
    quiet_24_candidate = (
        args.command == "sync"
        and not standalone
        and not guarded
        and opencode_v2_io.history_source_2x(version)
        and data.get("opencode_version") == version
        and data.get("ready") is True
        and not data.get("podman_args")
        and not data.get("devices")
        and not data.get("restore_incomplete")
        and not any(
            name.startswith(("CONTAINER_", "CONTAINERS_", "PODMAN_", "STORAGE_"))
            or name == "DOCKER_HOST"
            for name in os.environ
        )
    )
    if guarded:
        check_guarded_exec_environment(data, guarded.engine_env)
        guarded.begin(sys.modules[__name__], data)
    if data.get("opencode_version") != version:
        data["opencode_version"] = version
        atomic_json(path, data)
    exported = None
    if args.import_session:
        if standalone:
            raise BoxError(
                "--import-session reads host OpenCode history and cannot be used on a standalone workspace."
            )
        with loading_stage("Exporting host session", stage="session"):
            exported = export_host_session(path, data, args.import_session)
    code = 1
    recovered = False
    history_started = False
    manual_populated = False
    quiet_binding = _capture_quiet_sync_binding(data) if quiet_24_candidate else None
    manual_source = (
        {**data, "container": quiet_binding.container} if quiet_binding else None
    )
    manual_closing_source = client_returned = owner_closed = False
    error, owner, pressure_monitor = None, None, None
    stop_token, source, cleanup_data = None, None, data
    recovery_stop = None
    control_refusal = "control-unavailable"
    if guarded:
        stop_token = guarded.stop_token
    elif (
        opencode_compat.major(version) == 2
        and args.command != "sync"
        and path.is_file()
    ):
        try:
            stop_token = workspace_control.capture(path)
        except workspace_control.ControlError as exc:
            # Optional recovery never repairs unsafe control state or prevents
            # the ordinary owning launch/cleanup from retaining its old behavior.
            control_refusal = (
                "control-uncertain"
                if exc.category == "uncertain-control"
                else "control-state"
            )
        except OSError:
            pass
    concise = lifecycle_output.concise()
    report = history_recovery.Report(manual=args.command == "sync")
    report_token = history_recovery.REPORT.set(report)
    binding_token = _QUIET_SYNC_BINDING.set(quiet_binding)
    standalone_container_token = None
    try:
        with loading_stage(f"Starting {data['distro']} container", stage="container"):
            initial_info = (
                guarded.start(sys.modules[__name__], data)
                if guarded
                else start_container(path, manual_source or data)
            )
        if (
            not guarded
            and standalone
            and data.get("verify_runtime") is True
            and isinstance(initial_info, dict)
            and isinstance(initial_info.get("Id"), str)
            and re.fullmatch(r"[0-9a-f]{64}", initial_info["Id"])
        ):
            standalone_container_token = _STANDALONE_RUNTIME_CONTAINER.set(
                initial_info["Id"]
            )
        if args.command in ("start", "reset", "web"):
            if __package__:
                from . import resource_monitor
            else:
                import resource_monitor
            pressure_monitor = resource_monitor.start(
                sys.modules[__name__], path, data, initial_info, stop_token=stop_token
            )
            try:
                auto_limits = resource_monitor.read_policy(path)
            except (OSError, ValueError):
                startup_output.line(
                    "oc-box: Resource policy could not be verified; automatic increases are off.",
                    file=sys.stderr,
                )
            else:
                if auto_limits and (
                    pressure_monitor is None or not pressure_monitor.allow_updates
                ):
                    startup_output.line(
                        "oc-box: Automatic resource increases are unavailable for this run; "
                        "check the workspace's local cgroup v2 and runtime settings.",
                        file=sys.stderr,
                    )
        migration = runtime_safeguard.entrypoint_migration
        slot_bootstrap = bool(
            guarded
            and getattr(
                guarded.record,
                "layout",
                runtime_safeguard.native_runtime_guard.LEGACY_LAYOUT,
            )
            == runtime_safeguard.native_runtime_guard.SLOT_LAYOUT
            and data.get("ready") is not True
        )
        if guarded and (migration.needs_bootstrap(data) or slot_bootstrap):
            install_baseline(data, guarded=guarded)
            if slot_bootstrap:
                guarded.verify_slot_mount(sys.modules[__name__], data)
            with workspace_control.admission(path):
                guarded._unchanged(sys.modules[__name__])
                guarded.require_live(sys.modules[__name__], data, running=True)
                if migration.needs_bootstrap(data):
                    data[migration.RECEIPT] = {
                        **data[migration.RECEIPT],
                        "bootstrap": False,
                    }
                if slot_bootstrap:
                    data["ready"] = True
                atomic_json(path, data, durable=True)
        with loading_stage(
            "Preparing OpenCode and syncing configuration", stage="configuration"
        ):
            prepare_runtime(
                path,
                manual_source or data,
                version,
                **({"history_only": True} if args.command == "sync" else {}),
                **(
                    {"activity_timeline": True}
                    if args.command in ("start", "reset")
                    and getattr(args, "_activity_timeline", False)
                    else {}
                ),
                **(
                    {"inline_timestamps": True}
                    if args.command in ("start", "reset")
                    and getattr(args, "_inline_timestamps", False)
                    else {}
                ),
                **(
                    {
                        "image_preview": True,
                        "image_preview_snapshot": image_preview_snapshot,
                    }
                    if effective_image_preview(args)
                    else {}
                ),
                **(
                    {"seed_host_config": True}
                    if getattr(args, "_create_seed_config", False)
                    else {}
                ),
            )
        if getattr(args, "_create_no_start", False):
            mode_note = (
                f"Standalone workspace created ({data['id']}, OpenCode {version}).\n"
                "Conversations, config, and auth stay inside the container volume (no host OpenCode sync).\n"
                f"Start with: oc-box --project {shlex.quote(data['project'])}\n"
                f"Backup with: oc-box backup --workspace {data['id']} --output workspace.ocbox"
                if standalone
                else f"Workspace created ({data['id']}, OpenCode {version}).\n"
                f"Start with: oc-box --project {shlex.quote(data['project'])}"
            )
            print(mode_note)
            return 0
        if args.command == "sync":
            history_started = True
            report.attempted = True
            if quiet_binding is not None:
                _verify_quiet_sync_source(manual_source, quiet_binding)
            with loading_stage("Syncing session history", stage="history-sync"):
                if not guarded and opencode_compat.major(version) == 2:
                    scope = workspace_service.history_source(
                        sys.modules[__name__],
                        manual_source or data,
                        **({"stopped_source": True} if manual_source else {}),
                    )
                else:
                    scope = contextlib.nullcontext()
                with scope:
                    sync_sessions(
                        path,
                        manual_source or data,
                        announce=False,
                    )
                    manual_closing_source = True
                manual_closing_source = False
                manual_populated = bool(session_state(path).get("sessions"))
            return 0
        with contextlib.ExitStack() as services:
            owner = (
                services.enter_context(
                    workspace_service.Owner(
                        sys.modules[__name__],
                        path,
                        data,
                        ui_bridge=native_tabs.supports_web_tabs(version),
                        **(
                            {"image_preview": True}
                            if effective_image_preview(args)
                            else {}
                        ),
                    )
                )
                if opencode_compat.major(version) == 2
                else None
            )
            if owner:
                if guarded:
                    guarded.ready(sys.modules[__name__], data)
                if not standalone:
                    refusals = []
                    source = history_recovery.capture(
                        sys.modules[__name__],
                        data,
                        initial_info,
                        stop_token,
                        refusal=refusals.append,
                        runtime_digest=guarded.record.digest if guarded else None,
                        runtime_layout=getattr(
                            guarded.record,
                            "layout",
                            runtime_safeguard.native_runtime_guard.LEGACY_LAYOUT,
                        )
                        if guarded
                        else None,
                    )
                    owner._history_source = source
                    owner._stop_token = stop_token
                    owner._history_source_refusal = (
                        control_refusal
                        if stop_token is None
                        else refusals[0]
                        if refusals
                        else "source-unavailable"
                    )
                    if history_reader.snapshot_profile(version) is None:
                        history_recovery.report_compatibility_refusal(
                            "unsupported-version"
                        )
            history_started = not standalone
            if pressure_monitor is not None:
                pressure_monitor.owner = owner
                pressure_monitor.active.set()
            try:
                code = launch_client(path, data, args, version, exported, owner)
            finally:
                if pressure_monitor is not None:
                    pressure_monitor.active.clear()
            client_returned = True
        owner_closed = True
        if owner and report.attempted:
            clients = getattr(owner, "clients", None)
            owner_code = getattr(getattr(owner, "child", None), "returncode", None)
            if (
                type(clients) is not int
                or clients != 0
                or type(owner_code) is not int
                or owner_code != 0
            ):
                report.reason = "cleanup-unverified"
        failure = None
        if owner:
            failure = getattr(owner, "_history_failure", None) or getattr(
                owner, "_history_timeout", None
            )
        if failure is not None:
            code = code or 1
            report.attempted = True
            report.interrupted = getattr(failure, "interrupted_foreground", False)
            if report.reason is None:
                report.reason = _history_failure_reason(failure)
        if (
            source is not None
            and history_recovery.exit_retry_eligible(
                sys.modules[__name__], data, failure
            )
            and type(owner.clients) is int
            and owner.clients == 0
            and type(owner.child.returncode) is int
            and owner.child.returncode == 0
        ):
            cleanup_data = {**data, "container": source.container_id}
            report.recovery_attempted = True
            if getattr(failure, "history_audited_disconnect", False):
                recovery_stop = history_recovery.FinalStop()
            handoff = getattr(owner, "_live_sync_handoff", None) if owner else None
            rec_force_token = None
            rec_reimport_token = None
            if isinstance(handoff, tuple) and len(handoff) == 2:
                rec_force_token = _QUIT_FORCE_FULL_SESSIONS.set(handoff[0])
                rec_reimport_token = _QUIT_FORCE_REIMPORT_SESSIONS.set(handoff[1])
            try:
                recovered = (
                    history_recovery.recover(
                        sys.modules[__name__],
                        path,
                        data,
                        source,
                        **(
                            {"audited_disconnect": True, "final_stop": recovery_stop}
                            if recovery_stop is not None
                            else {}
                        ),
                    )
                    is True
                )
            finally:
                if rec_reimport_token is not None:
                    _QUIT_FORCE_REIMPORT_SESSIONS.reset(rec_reimport_token)
                if rec_force_token is not None:
                    _QUIT_FORCE_FULL_SESSIONS.reset(rec_force_token)
            if recovered:
                # Archival can recover without completing interrupted execution.
                # Never clear a real client failure or an observed foreground
                # interruption, or infer a missing client's exit status.
                client_code = getattr(owner, "_client_exit_code", None)
                if type(client_code) is int:
                    code = client_code or int(
                        getattr(failure, "interrupted_foreground", False)
                    )
        elif failure is not None:
            if isinstance(failure, HistoryWaitTimeout):
                history_recovery.report_skipped(
                    history_recovery.skip_reasons(owner, failure, closed=True)
                )
            if not concise:
                startup_output.line(
                    f"oc-box: history sync pending: {failure}\n"
                    "Container data retained. Retry with 'oc-box sync'.",
                    file=sys.stderr,
                )
    except BaseException as exc:
        error = exc
        if report.attempted:
            if manual_closing_source or (
                owner and client_returned and not owner_closed
            ):
                report.reason = "cleanup-unverified"
            elif report.reason != "cleanup-unverified":
                report.reason = _history_failure_reason(exc)
        if (
            history_started
            and not concise
            and not getattr(exc, "history_write_intent_unresolved", False)
            and not (
                report.manual
                and (
                    report.reason == "pending"
                    or getattr(exc, "history_source_category", None)
                    in _HISTORY_SOURCE_INSPECT_FIRST
                )
            )
        ):
            startup_output.line(
                "oc-box: Container data retained. Retry with 'oc-box sync'.",
                file=sys.stderr,
            )
        raise
    finally:
        if standalone_container_token is not None:
            _STANDALONE_RUNTIME_CONTAINER.reset(standalone_container_token)
        history_recovery.REPORT.reset(report_token)
        if pressure_monitor is not None:
            pressure_monitor.active.clear()
        try:
            if cleanup_data is data and (
                quiet_binding is None or quiet_binding.start_requested
            ):
                try:
                    with loading_stage("Stopping container", stage="shutdown"):
                        if manual_source is not None:
                            _stop_quiet_sync_source(manual_source)
                            if not quiet_binding.start_verified:
                                raise BoxError(
                                    "The bound history source start could not be verified."
                                )
                        else:
                            stop_container(cleanup_data)
                            if report.review_interrupted:
                                report.review_interrupted = (
                                    report.reason == "pending"
                                    and _interrupted_repair_hint_stopped(
                                        cleanup_data, initial_info
                                    )
                                )
                except BaseException as exc:
                    error = exc
                    report.reason = "cleanup-unverified"
                    if not report.attempted:
                        lifecycle_output.record(
                            "lifecycle.notice",
                            level="error",
                            stage="shutdown",
                            reason="cleanup-unverified",
                            outcome="failure",
                        )
                        if concise and isinstance(
                            error, (BoxError, OSError, ValueError)
                        ):
                            error.history_outcome_reported = True
                        with contextlib.suppress(OSError, ValueError):
                            startup_output.line(
                                "oc-box: Workspace shutdown could not be verified. "
                                "Container data retained; inspect the workspace on the host.",
                                file=sys.stderr,
                            )
                    elif not concise:
                        if report.manual:
                            message = (
                                "oc-box: Shutdown could not be verified. "
                                "Inspect the workspace before retrying with 'oc-box sync'."
                            )
                        else:
                            message = "oc-box: Container data retained. Retry with 'oc-box sync'."
                        startup_output.line(message, file=sys.stderr)
                    raise
                else:
                    _maybe_auto_clear_stopped_orphaned_jobs(
                        path,
                        data,
                        report,
                        version=version,
                        owner=owner,
                        error=error,
                    )
            elif cleanup_data is not data:
                try:
                    with (
                        loading_stage("Stopping container", stage="shutdown"),
                        history_recovery.budget(history_recovery.CLEANUP_BUDGET),
                    ):
                        if recovery_stop is None:
                            stop_container(cleanup_data)
                        else:
                            recovery_stop.finish(
                                sys.modules[__name__], path, cleanup_data
                            )
                except BaseException as exc:
                    # A saved snapshot is not a clean launch outcome unless the
                    # final stop also completes. Do not mask an existing exception.
                    code = code or 1
                    recovered = False
                    report.reason = "cleanup-unverified"
                    if not concise:
                        startup_output.line(
                            "oc-box: Final history-recovery cleanup could not be verified; "
                            "inspect the workspace on the host. Container data retained. "
                            "Retry with 'oc-box sync' after resolving the cleanup failure.",
                            file=sys.stderr,
                        )
                    if not isinstance(
                        exc, (BoxError, OSError, ValueError, subprocess.SubprocessError)
                    ):
                        error = exc
                        raise
                else:
                    _maybe_auto_clear_stopped_orphaned_jobs(
                        path,
                        data,
                        report,
                        version=version,
                        owner=owner,
                        error=error,
                    )
        finally:
            _QUIET_SYNC_BINDING.reset(binding_token)
            try:
                if report.attempted:
                    _report_history_result(report, recovered=recovered, error=error)
                    if (
                        not concise
                        and not recovered
                        and report.reason is None
                        and (
                            manual_populated
                            if args.command == "sync"
                            else report.populated
                        )
                    ):
                        _announce_history_synced()
            finally:
                if pressure_monitor is not None:
                    with contextlib.suppress(OSError, ValueError, RuntimeError):
                        pressure_monitor.close()
    if recovered and not concise:
        history_recovery.announce_saved()
        _announce_history_synced(recovered=True)
    return code


def native_tab_selection(data, last, connection):
    """Keep history discovery distinct from the native client's open tab set."""
    snapshot = native_tabs.inspect(sys.modules[__name__], data, connection=connection)
    if snapshot.status == "missing":
        return last, True
    if snapshot.status == "invalid":
        startup_output.line(
            "oc-box: Saved native tab state could not be verified; opening native home without reopening history.",
            file=sys.stderr,
        )
        return None, False
    inventory = list_container_sessions(data) if snapshot.tabs else []
    try:
        selected = native_tabs.choose(
            snapshot, inventory, last, directory=container_project(data)
        )
    except native_tabs.TabError as exc:
        raise BoxError(str(exc)) from None
    return selected, False


def launch_client(path, data, args, version, exported, owner=None):
    force_full_sids = set()
    if exported is not None:
        if isinstance(exported, dict) and valid_session_id(
            exported.get("info", {}).get("id")
        ):
            force_full_sids.add(exported["info"]["id"])
        with loading_stage("Importing and verifying host session", stage="session"):
            sessions = import_host_session(path, data, exported)
        if isinstance(sessions, dict) and valid_session_id(sessions.get("last")):
            force_full_sids.add(sessions["last"])
    else:
        with loading_stage("Finding workspace session", stage="session"):
            sessions = refresh_sessions(path, data)
    selected_session = sessions.get("last") if not args.new else None
    allow_creation, created_session = True, False
    explicit_web = getattr(args, "web_session", None) if args.command == "web" else None
    if owner and explicit_web is not None:
        detail = workspace_service.api(
            sys.modules[__name__],
            data,
            owner.connection,
            "GET",
            "/api/session/" + explicit_web,
        )
        if isinstance(detail, dict) and isinstance(detail.get("data"), dict):
            detail = detail["data"]
        if (
            not isinstance(detail, dict)
            or detail.get("id") != explicit_web
            or detail.get("parentID")
        ):
            raise BoxError(
                f"Session {explicit_web} is not an active root session in this workspace."
            )
        selected_session, allow_creation = explicit_web, False
    if (
        owner
        and explicit_web is None
        and version in native_tabs.AUTO_RESUME_RELEASES
        and not any(
            (args.new, exported is not None, getattr(args, "resume", False), args.model)
        )
    ):
        selected_session, allow_creation = native_tab_selection(
            data, selected_session, owner.connection
        )
    mutated_selected = False
    if owner:
        selected_model = opencode_compat.model(args.model) if args.model else None
        if not selected_session and allow_creation:
            payload = {"location": {"directory": container_project(data)}}
            if selected_model:
                payload["model"] = selected_model
            created = workspace_service.api(
                sys.modules[__name__],
                data,
                owner.connection,
                "POST",
                "/api/session",
                payload,
            )
            selected_session = created["data"]["id"]
            if not valid_session_id(selected_session):
                raise BoxError("Invalid OpenCode 2.x session creation response.")
            created_session = True
            mutated_selected = True
        elif selected_model:
            workspace_service.api(
                sys.modules[__name__],
                data,
                owner.connection,
                "POST",
                "/api/session/" + selected_session + "/model",
                {"model": selected_model},
            )
            mutated_selected = True
        owner.publish(selected_session)
    if mutated_selected and valid_session_id(selected_session):
        force_full_sids.add(selected_session)
    command = opencode_compat.tui(
        version,
        CONTAINER_OPENCODE,
        container_project(data),
        selected_session,
        None if owner else args.model,
        server=owner.connection["url"] if owner else None,
    )
    if not lifecycle_output.concise():
        if owner:
            selection = (
                "new session"
                if created_session
                else "resuming " + selected_session
                if selected_session is not None
                else "native home (no open session selected)"
            )
        else:
            selection = (
                "new session"
                if args.new or not sessions.get("last")
                else "resuming " + sessions["last"]
            )
        startup_output.line(
            f"oc-box: {data['distro']} | {data['project']} | {selection}", flush=True
        )
    report = history_recovery.REPORT.get()
    standalone = is_standalone(data)
    live_sync = None
    if (
        not standalone
        and owner is not None
        and type(owner) is workspace_service.Owner
        and args.command in ("start", "reset", "web")
        and effective_live_history_sync(args)
        and owner.ready is True
        and workspace_service.live_worker_eligible(owner.connection)
        and owner._named_stop_token is None
        and owner._guest_stop_token is None
        and runtime_safeguard.current() is None
        and history_recovery.FENCE.get() is None
        and opencode_compat.major(version) == 2
        and run is _DEFAULT_RUN
    ):
        if __package__:
            from . import host_archive_service, live_history_sync
        else:
            import host_archive_service
            import live_history_sync
        if host_archive_service._can_pin_child():
            live_sync = live_history_sync.LiveBackgroundSync(
                sys.modules[__name__],
                path,
                data,
                owner.connection,
                stop_token=getattr(owner, "_stop_token", None),
                state_root=state_root(),
            )
            live_sync.start()
    if owner is not None and callable(getattr(owner, "set_live_history_sync", None)):
        owner.set_live_history_sync(live_sync is not None)
    live_sync_stop = None
    try:
        if args.command == "web":
            assert owner is not None
            with workspace_service.studio_launch_context(
                path=path, owning=True, owner=owner
            ):
                code = workspace_service.web_session(
                    sys.modules[__name__],
                    data,
                    {
                        **owner.connection,
                        "session": selected_session,
                        "version": version,
                    },
                    args,
                )
        else:
            if not lifecycle_output.concise():
                startup_output.line(
                    "oc-box: Opening OpenCode; plugins and MCP servers may need time to initialize.",
                    flush=True,
                )
            file_open = effective_host_file_open(args, data)
            activity_timeline = getattr(args, "_activity_timeline", False)
            inline_timestamps = getattr(args, "_inline_timestamps", False)
            if activity_timeline and owner is None:
                startup_output.line(
                    "oc-box: Activity timeline unavailable: a compatible native OpenCode 2.x TUI is required.",
                    flush=True,
                )
            if inline_timestamps and owner is None:
                startup_output.line(
                    "oc-box: Inline timestamps unavailable: a compatible native OpenCode 2.x TUI is required.",
                    flush=True,
                )
            if file_open and owner is None:
                if __package__:
                    from . import file_preview
                else:
                    import file_preview
                file_preview.report_unavailable(
                    "private-native-client-unavailable"
                    if file_preview.supports(version)
                    else "native-version-unsupported"
                )
            live_history_sidebar = (
                live_sync is not None and effective_live_history_sync_sidebar(args)
            )
            features_sidebar_payload = (
                _client_features_sidebar_payload(
                    args,
                    data,
                    owner.connection,
                    ui_owner=True,
                    live_sync_active=live_sync is not None,
                )
                if owner is not None
                else None
            )
            code = run_native_tui(
                data,
                workspace_service.client_command(
                    sys.modules[__name__],
                    data,
                    owner.connection,
                    command,
                    interactive=True,
                    ui_owner=True,
                    file_preview=file_open,
                    **({"activity_timeline": True} if activity_timeline else {}),
                    **({"inline_timestamps": True} if inline_timestamps else {}),
                    **(
                        {"live_history_sync_sidebar": True}
                        if live_history_sidebar
                        else {}
                    ),
                    **(
                        {"features_sidebar": features_sidebar_payload}
                        if features_sidebar_payload is not None
                        else {}
                    ),
                )
                if owner
                else exec_command(data, command, interactive=True),
                owner.connection if owner else None,
                host_drop_enabled=effective_host_drop(args),
                host_drop_required=getattr(args, "host_drop", None) is True,
                **(
                    {
                        "host_clipboard_reader": args._host_clipboard_reader,
                        "host_clipboard_symlinks": effective_host_clipboard_symlinks(
                            args
                        ),
                    }
                    if effective_host_clipboard(args)
                    else {}
                ),
            )
    except (KeyboardInterrupt, SystemExit):
        if report is not None and not standalone:
            report.attempted = True
        raise
    else:
        if report is not None and not standalone:
            report.attempted = True
    finally:
        if live_sync is not None:
            live_sync._stop_event.set()
        try:
            if owner:
                owner.wait_clients()
        finally:
            if live_sync is not None:
                live_sync_stop = live_sync.stop(timeout=35.0)
    if owner:
        owner._client_exit_code = code
    live_sync_clean = live_sync is None or bool(
        not live_sync.is_alive()
        and isinstance(live_sync_stop, dict)
        and live_sync_stop.get("write_clean", live_sync_stop.get("clean_stop", False))
        is True
    )
    force_reimport_sids = set()
    if isinstance(live_sync_stop, dict):
        touched = live_sync_stop.get("touched_sessions")
        if isinstance(touched, (list, set, frozenset, tuple)):
            force_full_sids.update(sid for sid in touched if valid_session_id(sid))
        uncertain_sids = live_sync_stop.get("host_uncertain_sessions")
        if isinstance(uncertain_sids, (list, set, frozenset, tuple)):
            force_reimport_sids.update(
                sid for sid in uncertain_sids if valid_session_id(sid)
            )
    if live_sync is not None and callable(getattr(live_sync, "touched_sessions", None)):
        touched = live_sync.touched_sessions()
        if isinstance(touched, (list, set, frozenset, tuple)):
            force_full_sids.update(sid for sid in touched if valid_session_id(sid))
    if live_sync is not None and callable(
        getattr(live_sync, "host_uncertain_sessions", None)
    ):
        uncertain_sids = live_sync.host_uncertain_sessions()
        if isinstance(uncertain_sids, (list, set, frozenset, tuple)):
            force_reimport_sids.update(
                sid for sid in uncertain_sids if valid_session_id(sid)
            )
    force_full_sids.update(force_reimport_sids)
    handoff_force_full = (
        frozenset(force_full_sids) if live_sync_clean else _QUIT_FORCE_ALL
    )
    handoff_force_reimport = frozenset(force_reimport_sids)
    if owner is not None:
        owner._live_sync_handoff = (handoff_force_full, handoff_force_reimport)
    bg_metrics = None
    if live_sync is not None and isinstance(live_sync_stop, dict):
        bg_map = (
            ("bg_synced", "synced_count"),
            ("bg_cli_fallback", "cli_fallback_count"),
            ("bg_skipped_busy", "skipped_busy"),
            ("bg_deferred_host", "deferred_host_service"),
            ("bg_deferred_large", "deferred_large"),
            ("bg_errors", "errors"),
        )
        parsed_bg = {}
        for metric_name, src_key in bg_map:
            raw_val = live_sync_stop.get(src_key)
            if type(raw_val) is int and raw_val >= 0:
                parsed_bg[metric_name] = min(raw_val, 9999)
        if parsed_bg:
            bg_metrics = parsed_bg
    source_ready = False
    try:
        if live_sync is not None and live_sync.is_alive():
            error = BoxError(
                "Live background history sync could not be stopped cleanly."
            )
            error.history_source_cleanup_failed = True
            raise error
        if live_sync is not None and not (
            live_sync_stop and live_sync_stop.get("clean_stop")
        ):
            lifecycle_output.record(
                "history.pass",
                level="debug",
                stage="private-endpoint",
                reason="cleanup-unverified",
                outcome="failure",
                **({"metrics": bg_metrics} if bg_metrics is not None else {}),
            )
        elif live_sync is not None and not (
            isinstance(live_sync_stop, dict)
            and live_sync_stop.get(
                "write_clean", live_sync_stop.get("clean_stop", False)
            )
            is True
        ):
            lifecycle_output.record(
                "history.pass",
                level="debug",
                stage="private-endpoint",
                reason="write-unclean",
                outcome="failure",
                **({"metrics": bg_metrics} if bg_metrics is not None else {}),
            )
        elif live_sync is not None and bg_metrics is not None:
            lifecycle_output.record(
                "history.pass",
                level="debug",
                stage="private-endpoint",
                outcome="success",
                metrics=bg_metrics,
            )
        if owner:
            owner_child = getattr(owner, "child", None)
            cancel_status = {}
            if (
                getattr(owner, "closing", False) is True
                and type(getattr(owner, "clients", None)) is int
                and owner.clients == 0
                and (owner_child is None or owner_child.poll() is None)
                and opencode_compat.major(version) == 2
            ):
                if (
                    workspace_service.cancel_background_jobs_on_exit
                    is _DEFAULT_CANCEL_BACKGROUND_JOBS
                ):
                    exit_cancelled = workspace_service.cancel_background_jobs_on_exit(
                        sys.modules[__name__],
                        data,
                        owner.connection,
                        status_out=cancel_status,
                    )
                else:
                    exit_cancelled = workspace_service.cancel_background_jobs_on_exit(
                        sys.modules[__name__], data, owner.connection
                    )
                owner._exit_jobs_cancelled = int(
                    cancel_status.get("cancelled", exit_cancelled or 0)
                )
            allow_fast_fail = (
                not standalone
                and getattr(owner, "_history_source", None) is not None
                and cancel_status.get("supported") is True
                and workspace_service.wait_history is _DEFAULT_WAIT_HISTORY
            )
            with loading_stage(
                "Waiting for OpenCode activity to settle", stage="history-wait"
            ):
                workspace_service.wait_history(
                    sys.modules[__name__],
                    data,
                    owner.connection,
                    **({"after_exit_cancel": True} if allow_fast_fail else {}),
                )
            source_ready = True
        if standalone:
            # Standalone workspaces keep all conversations inside the container
            # volume; update only local workspace session pointers (last/sessions).
            with loading_stage("Recording workspace session state", stage="session"):
                refresh_sessions(path, data)
            return code
        with loading_stage("Syncing session history", stage="history-sync"):
            # Only select the output representation of the existing serial
            # export. The normal owner, checks and helper lifecycle still apply.
            quit_connection = (
                owner.connection
                if source_ready
                and type(owner) is workspace_service.Owner
                and args.command in ("start", "reset", "web")
                and type(code) is int
                and (code == 0 or (code == 130 and args.command in ("start", "reset")))
                and owner.ready is True
                and owner.closing is True
                and owner.clients == 0
                and owner._named_stop_token is None
                and owner._guest_stop_token is None
                and runtime_safeguard.current() is None
                else None
            )
            token = _QUIT_EXPORT_CONNECTION.set(quit_connection)
            force_token = _QUIT_FORCE_FULL_SESSIONS.set(handoff_force_full)
            reimport_token = _QUIT_FORCE_REIMPORT_SESSIONS.set(handoff_force_reimport)
            try:
                sync_sessions(path, data)
            finally:
                _QUIT_FORCE_REIMPORT_SESSIONS.reset(reimport_token)
                _QUIT_FORCE_FULL_SESSIONS.reset(force_token)
                _QUIT_EXPORT_CONNECTION.reset(token)
    except (BoxError, ValueError, KeyError) as exc:
        concise = lifecycle_output.concise()
        if standalone:
            if isinstance(exc, HistoryWaitTimeout):
                startup_output.line(
                    "oc-box: OpenCode activity did not settle before shutdown; "
                    "interrupted work may be incomplete. Container data retained inside the standalone workspace volume.",
                    file=sys.stderr,
                )
            else:
                startup_output.line(
                    f"oc-box: Standalone session state update skipped ({exc}); "
                    "container data retained inside the workspace volume.",
                    file=sys.stderr,
                )
            return code or 1
        if report is not None:
            report.reason = _history_failure_reason(exc)
            report.interrupted = getattr(exc, "interrupted_foreground", False)
            if report.phase is None and not source_ready and owner is not None:
                report.phase = "waiting for native history"
        if isinstance(exc, HistoryWaitTimeout) and not concise:
            startup_output.line(f"oc-box: {exc.diagnostic}", file=sys.stderr)
            if exc.timing_diagnostic is not None:
                startup_output.line(f"oc-box: {exc.timing_diagnostic}", file=sys.stderr)
        if (
            owner
            and getattr(owner, "_history_source", None) is not None
            and (
                history_reader.snapshot_profile(version)
                not in history_reader.SNAPSHOT_24_PLUS
                or source_ready
                or isinstance(exc, HistoryWaitTimeout)
            )
            and (
                not getattr(exc, "history_audited_disconnect", False)
                or args.command in ("start", "reset")
            )
            and history_recovery.exit_retry_eligible(sys.modules[__name__], data, exc)
        ):
            owner._history_failure = exc
            if isinstance(exc, HistoryWaitTimeout):
                owner._history_timeout = exc
            if not concise:
                startup_output.line(
                    "oc-box: Live history synchronization did not finish. "
                    "Closing the owner before one automatic, bounded "
                    "post-stop persisted-history snapshot attempt.",
                    file=sys.stderr,
                )
                if getattr(exc, "interrupted_foreground", False):
                    startup_output.line(
                        "oc-box: Foreground execution was still active. "
                        "Saving persisted history will not complete interrupted work.",
                        file=sys.stderr,
                    )
            return code or 1
        if isinstance(exc, HistoryWaitTimeout):
            history_recovery.report_skipped(history_recovery.skip_reasons(owner, exc))
            if report is not None:
                report.reason = (
                    history_recovery.compatibility_category(
                        getattr(owner, "_history_source_refusal", None)
                    )
                    or report.reason
                )
        history_recovery.report_compatibility_refusal(
            _history_compatibility_refusal(exc)
        )
        if not concise and not getattr(exc, "history_write_intent_unresolved", False):
            startup_output.line(
                f"oc-box: history sync pending: {exc}\nContainer data retained. Retry with 'oc-box sync'.",
                file=sys.stderr,
            )
        return code or 1
    return code


def resource_ids(kind, ident):
    command = {
        "container": ("ps", "-aq"),
        "volume": ("volume", "ls", "-q"),
        "network": ("network", "ls", "-q"),
    }[kind]
    return podman(
        *command, "--filter", f"label={LABEL}={ident}", capture=True
    ).stdout.split()


def remove_resources(data, *, keep_home=False):
    # Only resources carrying this exact workspace ownership label are eligible.
    removed_volumes = set()
    for kind in ("container", "volume", "network"):
        if kind == "volume" and keep_home:
            continue
        for ident in resource_ids(kind, data["id"]):
            info = json.loads(podman(kind, "inspect", ident, capture=True).stdout)[0]
            labels = (
                info.get(
                    "Labels",
                    info.get("labels", info.get("Config", {}).get("Labels", {})),
                )
                or {}
            )
            if labels.get(LABEL) != data["id"]:
                raise BoxError(f"Ownership mismatch for {kind} {ident}")
            with (
                _live_limit_transition_gate(data)
                if kind == "container"
                else contextlib.nullcontext()
            ):
                podman(
                    kind,
                    "rm",
                    *(["--force"] if kind == "container" else []),
                    ident,
                    capture=True,
                )
            if kind == "volume":
                removed_volumes.add(ident)
    slot_volume = data.get("slot_volume")
    if (
        not keep_home
        and isinstance(slot_volume, str)
        and slot_volume
        and slot_volume not in removed_volumes
    ):
        try:
            expected_slot = runtime_slot.slot_volume_name(data.get("id"))
        except runtime_slot.SlotError:
            raise BoxError("Invalid workspace ID for runtime slot volume.") from None
        if slot_volume != expected_slot:
            raise BoxError("Runtime slot volume does not match the workspace ID.")
        exists = podman("volume", "exists", slot_volume, capture=True, check=False)
        if exists.returncode == 0:
            info = json.loads(
                podman("volume", "inspect", slot_volume, capture=True).stdout
            )[0]
            if not runtime_slot.is_valid_slot_volume_info(
                info, sys.modules[__name__], data["id"], slot_volume
            ):
                raise BoxError(f"Ownership mismatch for volume {slot_volume}")
            podman("volume", "rm", slot_volume, capture=True)
        elif exists.returncode != 1:
            raise BoxError(f"Cannot check runtime slot volume {slot_volume}.")
    # Base images are shared cache. Never prune them globally.


def retain_archive_provenance(path, data):
    """Keep private, verified recovery evidence, not an active workspace entry."""
    retired = state_root() / "retired" / data["id"]
    count = 0
    for source in sorted((path.parent / "history").glob("*.json")):
        archive = read_json(source)
        ident = source.stem
        validate_session_export(archive, ident)
        namespace = data["id"] + ("-v2" if opencode_compat.native(archive) else "")
        prefix = "ses_" + hashlib.sha256(namespace.encode()).hexdigest()[:12] + "_"
        if (
            not ident.startswith(prefix)
            or opencode_compat.directory(archive) != data["project"]
        ):
            raise BoxError(
                "Archive provenance does not match the selected workspace; refusing cleanup before history can be retained."
            )
        retired.mkdir(parents=True, exist_ok=True, mode=0o700)
        atomic_json(retired / "history" / source.name, archive)
        count += 1
    if count:
        atomic_json(
            retired / "workspace.json", {"id": data["id"], "project": data["project"]}
        )
        print(f"Private archive recovery provenance retained at {retired}.")


_GUARDED_PURGE_RESELECT = (
    "This workspace requires the exact guarded purge path. No resources were "
    "removed. Reselect it with 'oc-box purge --workspace WORKSPACE_ID'."
)


def purge(path, data, args, *, before_effects=None):
    # This legacy removal path is only for unguarded workspaces. In particular
    # a caller must never use it after a successful guarded history read.
    if (
        runtime_safeguard.current() is not None
        or runtime_safeguard.load(sys.modules[__name__], path) is not None
        or runtime_safeguard.entrypoint_migration.durable_registry(data)
    ):
        raise BoxError(_GUARDED_PURGE_RESELECT)
    if before_effects is None:
        catalog = _bulk_purge_route(path) if args.all else contextlib.nullcontext()
        with (
            catalog as check_catalog,
            _ordinary_workspace_route(path, data, "purge") as check_route,
        ):

            def recheck():
                check_route()
                if check_catalog is not None:
                    check_catalog()

            return purge(path, data, args, before_effects=recheck)
    standalone = is_standalone(data)
    if standalone and args.delete_sessions:
        raise BoxError(
            "--delete-sessions applies only to host-synced workspaces. "
            "Standalone conversations exist only inside the container volume and are removed with plain 'oc-box purge'."
        )
    uninitialized_slot = bool(data.get("slot_volume")) and data.get("ready") is False
    skip_history = (
        standalone or bool(data.get("restore_incomplete")) or uninitialized_slot
    )
    if not skip_history or args.all or args.delete_sessions:
        if not standalone:
            try:
                dependencies.require("history")
            except dependencies.DependencyError as exc:
                raise BoxError(str(exc)) from exc
    project = Path(data["project"])
    marker = project / MARKER

    def _project_marker_matches():
        if not (
            project.is_dir()
            and not project.is_symlink()
            and workspace_identity.same_project(data, project)
        ):
            return False
        try:
            return read_workspace_marker(project) == data["id"]
        except BoxError:
            return False

    marker_matches = _project_marker_matches()
    if args.all and (project.exists() or project.is_symlink()) and not marker_matches:
        raise BoxError(
            "Project identity or marker belongs to another workspace; refusing --all before deleting any history or resources. For stale duplicate cleanup use plain 'oc-box purge --workspace "
            + data["id"]
            + "' to retain project files and host history."
        )
    if not standalone and (not skip_history or args.all or args.delete_sessions):
        release = detect_opencode_release()
        if opencode_compat.major(release) != opencode_compat.major(
            data.get("opencode_version", "1.0.0")
        ):
            raise BoxError(
                "Host/container OpenCode major versions differ. Run a normal launch or 'oc-box sync' with the new host release before purge so history is migrated and verified; no resources were deleted."
            )
    if not args.yes:
        summary = "sandbox resources and oc-box metadata"
        if standalone:
            summary += (
                ", AND ALL STANDALONE CONVERSATIONS, CONFIG, AND AUTH IN THE CONTAINER VOLUME "
                "(not mirrored to host OpenCode; run 'oc-box backup' first to keep them)"
            )
        elif args.delete_sessions or args.all:
            summary += ", associated OpenCode conversations"
        if args.all:
            summary += f", AND ALL FILES IN {data['project']}"
        answer = input(f"Delete {summary}? Type {data['id'][:8]} to confirm: ")
        if answer != data["id"][:8]:
            raise BoxError("Purge cancelled.")
    # Refusal here must not enter the ordinary stop in the finally below.
    before_effects()
    # Keep default purge history-preserving even if the previous exit was
    # interrupted. A failed sync leaves the volume intact for manual recovery.
    try:
        if (
            not standalone
            and not (args.delete_sessions or args.all)
            and not skip_history
            and inspect_owned(data)
            and Path(data["project"]).is_dir()
        ):
            info = inspect_owned(data)
            if not info["State"]["Running"]:
                podman("start", data["container"], capture=True)
            sync_sessions(path, data)
    finally:
        stop_container(data)
    if not standalone:
        if args.delete_sessions or args.all:
            recorded = session_state(path)
            for ident in recorded.get("host_sessions", {}).values():
                if not re.fullmatch(r"ses[A-Za-z0-9_-]+", ident):
                    raise BoxError("Invalid stored session ID.")
                run(
                    host_command(data, "--pure", "session", "delete", ident),
                    env=private_host_env(path, data),
                    cwd=path.parent / "controller",
                    timeout=60,
                )
        else:
            retain_archive_provenance(path, data)
    remove_resources(data)
    marker_matches = _project_marker_matches()
    if args.all and project.exists():
        if not marker_matches:
            raise BoxError(
                "Project identity changed; sandbox removed, but refusing to delete the host directory."
            )
        validate_project(project)
        shutil.rmtree(project)
    elif marker_matches:
        marker.unlink()
    shutil.rmtree(path.parent)
    print(
        "Workspace purged."
        + (
            " Project files retained (standalone container conversations removed)."
            if standalone and not args.all
            else " Project files and OpenCode history retained."
            if not args.all and not args.delete_sessions
            else ""
        )
    )


def parser():
    result = cli_help.LauncherParser(
        prog="oc-box",
        description="Run full OpenCode in rootless Podman; sync session history to the host on exit.",
    )
    result.add_argument(
        "command",
        nargs="?",
        choices=(
            "create",
            "start",
            "stop",
            "sync",
            "reset",
            "repair",
            "terminal",
            "web",
            "upgrade",
            "secrets",
            "credentials",
            "backup",
            "backup-info",
            "restore",
            "purge",
            "list",
            "distros",
            "status",
            "logs",
            "doctor",
            "completion",
            "addon",
            "tui",
            "share",
            "attach",
            "preferences",
            "runtime-check",
        ),
        default=cli_help.DEFAULT_COMMAND,
        help="operation to run; omitting it starts or resumes OpenCode",
    )
    result.add_argument(
        "--project",
        type=Path,
        metavar="PATH",
        help="select the host project directory",
    )
    info = result.add_mutually_exclusive_group()
    info.add_argument(
        "--status",
        action="store_true",
        help="report workspace CPU, RAM, storage, and session details without starting containers",
    )
    info.add_argument(
        "--about",
        action="store_true",
        help="show version, author, and contributor information",
    )
    info.add_argument(
        "--version", action="store_true", help="show the commit-derived oc-box version"
    )
    formats = result.add_mutually_exclusive_group()
    formats.add_argument(
        "--json",
        action="store_true",
        help="emit the workspace status report as JSON",
    )
    formats.add_argument(
        "--table",
        action="store_true",
        help="show workspace status as human-readable field/value tables",
    )
    result.add_argument(
        "--check",
        action="store_true",
        help="with upgrade, preview the selected published channel without installing",
    )
    result.add_argument(
        "--force",
        dest="upgrade_force",
        action="store_true",
        help="with upgrade, reinstall the selected published release even when current",
    )
    result.add_argument(
        "--rollback",
        dest="upgrade_rollback",
        action="store_true",
        help="with upgrade (GitHub installation only), switch back to the retained previous local release",
    )
    result.add_argument(
        "--prune",
        dest="upgrade_prune",
        action="store_true",
        help="with upgrade (GitHub installation only), remove all unused old local releases (forfeits offline --rollback until next upgrade)",
    )
    channel = result.add_mutually_exclusive_group()
    channel.add_argument(
        "--stable",
        dest="update_channel",
        action="store_const",
        const="stable",
        help="select the stable release channel for upgrade; remember it after a successful selection",
    )
    channel.add_argument(
        "--devel",
        dest="update_channel",
        action="store_const",
        const="devel",
        help="select the development release channel for upgrade; remember it after a successful selection",
    )
    vault_upgrade = result.add_mutually_exclusive_group()
    vault_upgrade.add_argument(
        "--vault",
        dest="upgrade_vault",
        action="store_true",
        help="with upgrade, add optional vault dependencies to the selected release",
    )
    vault_upgrade.add_argument(
        "--without-vault",
        dest="upgrade_without_vault",
        action="store_true",
        help="with upgrade (GitHub installation only), omit optional vault dependencies while keeping any existing vault file untouched",
    )
    tui_upgrade = result.add_mutually_exclusive_group()
    tui_upgrade.add_argument(
        "--tui",
        dest="upgrade_tui",
        action="store_true",
        help="with upgrade, add optional dashboard dependencies when the selected release supports them",
    )
    tui_upgrade.add_argument(
        "--without-tui",
        dest="upgrade_without_tui",
        action="store_true",
        help="with upgrade (GitHub installation only), omit optional dashboard dependencies",
    )
    studio_upgrade = result.add_mutually_exclusive_group()
    studio_upgrade.add_argument(
        "--studio",
        dest="upgrade_studio",
        action="store_true",
        help="with upgrade, install optional Studio web interface files when the selected release supports them",
    )
    studio_upgrade.add_argument(
        "--without-studio",
        dest="upgrade_without_studio",
        action="store_true",
        help="with upgrade (GitHub installation only), omit optional Studio web interface files while keeping workspaces, history, and any local CA untouched",
    )
    result.add_argument(
        "--maintenance",
        action="store_true",
        help="with terminal, open the restricted maintenance shell instead of a V2 live session client",
    )
    result.add_argument(
        "--auto-update",
        choices=("on", "off"),
        help="with upgrade, toggle automatic updates for a GitHub installation (not a Python package)",
    )
    result.add_argument(
        "--workspace",
        metavar="ID",
        help="select a registered workspace by ID; takes precedence over --project",
    )
    result.add_argument(
        "--private-home",
        dest="repair_private_home",
        action="store_true",
        help="with repair, confirm a persistent identity for an existing converted private home",
    )
    result.add_argument(
        "--persisted",
        action="store_true",
        help="with sync, use only a guarded snapshot of an existing stopped workspace",
    )
    result.add_argument(
        "--repair-interrupted",
        action="store_true",
        help="with sync, guide repair of interrupted subagents on an existing live owner",
    )
    result.add_argument(
        "--distro",
        help="distribution for a new environment; see 'oc-box reset --help' to switch",
    )
    result.add_argument(
        "--standalone",
        action="store_true",
        help="with create, keep OpenCode binary, config, auth, and DB strictly inside the container (no host OpenCode required)",
    )
    result.add_argument(
        "--opencode-version",
        dest="opencode_version",
        metavar="VERSION",
        help="with create --standalone or reset on a standalone workspace, pin an exact OpenCode 1.x/2.x release (e.g. 2.5.1)",
    )
    result.add_argument(
        "--seed-config",
        dest="seed_config",
        action="store_true",
        help="with create --standalone, make a one-time initial copy of host ~/.config/opencode into the container",
    )
    result.add_argument(
        "--no-start",
        dest="no_start",
        action="store_true",
        help="with create, initialize the workspace and container without launching OpenCode",
    )
    verify_rt_choice = result.add_mutually_exclusive_group()
    verify_rt_choice.add_argument(
        "--verify-runtime",
        dest="verify_runtime",
        action="store_const",
        const=True,
        default=None,
        help="with create --standalone or reset on standalone V2, verify the installed OpenCode ELF SHA-256 against the official npm tarball and pin it",
    )
    verify_rt_choice.add_argument(
        "--no-verify-runtime",
        dest="verify_runtime",
        action="store_const",
        const=False,
        help="with reset on standalone V2, disable standalone OpenCode runtime SHA-256 verification",
    )
    group = result.add_mutually_exclusive_group()
    group.add_argument(
        "--new",
        action="store_true",
        help="start a new conversation in this environment",
    )
    group.add_argument(
        "--resume",
        action="store_true",
        help="require an existing workspace and try its remembered conversation",
    )
    group.add_argument(
        "--import-session",
        metavar="SESSION_ID",
        help="copy a host conversation from this project into the container and resume it",
    )
    result.add_argument(
        "--model",
        metavar="PROVIDER/MODEL",
        help="choose the native OpenCode model for the launch; use provider/model syntax",
    )
    image_preview_choice = result.add_mutually_exclusive_group()
    image_preview_choice.add_argument(
        "--image-preview",
        action="store_const",
        const=True,
        default=None,
        help="V2 owning start/reset TUI only: enable prompt/session image previews for this owner without changing saved CLI preferences",
    )
    image_preview_choice.add_argument(
        "--no-image-preview",
        dest="image_preview",
        action="store_const",
        const=False,
        help="owning start/reset TUI only: skip the launcher preview override for this launch",
    )
    file_open_choice = result.add_mutually_exclusive_group()
    file_open_choice.add_argument(
        "--host-file-open",
        action="store_const",
        const=True,
        default=None,
        help="enable Ctrl-click opening of private host-side file copies for this native TUI client",
    )
    file_open_choice.add_argument(
        "--no-host-file-open",
        dest="host_file_open",
        action="store_const",
        const=False,
        help="disable Ctrl-click host opening for this native TUI client",
    )
    host_drop_choice = result.add_mutually_exclusive_group()
    host_drop_choice.add_argument(
        "--host-drop",
        dest="host_drop",
        action="store_const",
        const=True,
        default=None,
        help="save host file importing enabled for this workspace (default on for supported native TUI clients)",
    )
    host_drop_choice.add_argument(
        "--no-host-drop",
        dest="host_drop",
        action="store_const",
        const=False,
        help="save host file importing disabled for this workspace",
    )
    clipboard_choice = result.add_mutually_exclusive_group()
    clipboard_choice.add_argument(
        "--host-clipboard",
        action="store_const",
        const=True,
        default=None,
        help="save Ctrl+Y host clipboard importing enabled for this workspace (default off)",
    )
    clipboard_choice.add_argument(
        "--no-host-clipboard",
        dest="host_clipboard",
        action="store_const",
        const=False,
        help="save host clipboard importing disabled for this workspace",
    )
    clipboard_symlinks = result.add_mutually_exclusive_group()
    clipboard_symlinks.add_argument(
        "--host-clipboard-symlinks",
        dest="host_clipboard_symlinks",
        action="store_const",
        const=True,
        default=None,
        help="save symlink following for clipboard files (requires clipboard importing; default follows them)",
    )
    clipboard_symlinks.add_argument(
        "--no-host-clipboard-symlinks",
        dest="host_clipboard_symlinks",
        action="store_const",
        const=False,
        help="save strict no-symlink clipboard file importing for this workspace (requires clipboard importing)",
    )
    result.add_argument(
        "--credential-mode",
        choices=("none", "env", "selected", "vault"),
        help="with credentials, select isolated (none), env forwarding, explicit names, or the V2 global vault",
    )
    result.add_argument(
        "--no-vault",
        action="store_true",
        help="V2 owning start/reset/web only: skip vault use for this launch without changing saved policy",
    )
    live_history_sync_choice = result.add_mutually_exclusive_group()
    live_history_sync_choice.add_argument(
        "--live-history-sync",
        dest="live_history_sync",
        action="store_const",
        const=True,
        default=None,
        help="V2 owning start/reset/web only: save and enable paced background history sync during the session (default: on); Quit sync stays enabled",
    )
    live_history_sync_choice.add_argument(
        "--no-live-history-sync",
        dest="live_history_sync",
        action="store_const",
        const=False,
        help="V2 owning start/reset/web only: save and disable paced background history sync during the session; Quit sync stays enabled",
    )
    live_history_sync_sidebar_choice = result.add_mutually_exclusive_group()
    live_history_sync_sidebar_choice.add_argument(
        "--live-history-sync-sidebar",
        dest="live_history_sync_sidebar",
        action="store_const",
        const=True,
        default=None,
        help="V2 owning start/reset/web only: save and show live history sync status in the right sidebar when live sync is enabled (default: on)",
    )
    live_history_sync_sidebar_choice.add_argument(
        "--no-live-history-sync-sidebar",
        dest="live_history_sync_sidebar",
        action="store_const",
        const=False,
        help="V2 owning start/reset/web only: save and hide live history sync status in the right sidebar (requires live history sync)",
    )
    features_sidebar_choice = result.add_mutually_exclusive_group()
    features_sidebar_choice.add_argument(
        "--features-sidebar",
        dest="features_sidebar",
        action="store_const",
        const=True,
        default=None,
        help="V2 owning start/reset only: save and show active oc-box features in the right sidebar (default: on)",
    )
    features_sidebar_choice.add_argument(
        "--no-features-sidebar",
        dest="features_sidebar",
        action="store_const",
        const=False,
        help="V2 owning start/reset only: save and hide active oc-box features in the right sidebar",
    )
    result.add_argument(
        "--runtime-guard",
        action="store_true",
        help="enroll an existing stopped V2 workspace in isolated runtime preflight",
    )
    result.add_argument(
        "--runtime-slots",
        action="store_true",
        help="create or launch a read-only digest-slot V2 workspace on stock Podman",
    )
    conversion = result.add_mutually_exclusive_group()
    conversion.add_argument(
        "--convert-legacy-container",
        action="store_true",
        help="approve replacing a stopped legacy container while retaining its private home and OS",
    )
    conversion.add_argument(
        "--rebuild-legacy-container",
        action="store_true",
        help="after a verified snapshot failure, approve rebuilding only the legacy container OS",
    )
    result.add_argument(
        "--env-secret",
        action="append",
        metavar="NAME",
        help="with credentials, allow a named sourced environment credential; repeatable",
    )
    result.add_argument(
        "--vault-secret",
        action="append",
        metavar="NAME",
        help="with credentials, select a named encrypted vault credential; repeatable",
    )
    result.add_argument(
        "--clear-credentials",
        action="store_true",
        help="with credentials, clear saved credential-name selections before adding new names",
    )
    result.add_argument("--cpus", help="CPU limit (new workspace default: 4)")
    result.add_argument("--memory", help="memory limit (new workspace default: 8g)")
    result.add_argument(
        "--pids-limit",
        type=int,
        metavar="N",
        help="process limit, at least 32 (new workspace default: 2048)",
    )
    result.add_argument(
        "--plan",
        dest="reset_plan",
        action="store_true",
        help="with reset, preview the selected action without engine probes or writes",
    )
    result.add_argument(
        "--recreate",
        dest="reset_recreate",
        action="store_true",
        help="with reset, explicitly rebuild the OS and launch OpenCode",
    )
    result.add_argument(
        "--swap",
        metavar="SIZE",
        help="with reset, set a swap-only ceiling in addition to the RAM limit",
    )
    for option, metavar, resource in (
        ("pids", "N|off", "task count"),
        ("cpus", "N|off", "CPU cores"),
        ("memory", "SIZE|off", "RAM"),
        ("swap", "SIZE|off", "swap"),
    ):
        result.add_argument(
            f"--auto-{option}-max",
            metavar=metavar,
            help=f"with reset, save a host-only ceiling for automatic {resource} increases; off disables it",
        )
    result.add_argument(
        "--device",
        action="append",
        metavar="MAPPING",
        help="add a persistent Podman device mapping; repeat for multiple devices",
    )
    result.add_argument(
        "--podman-arg",
        action="append",
        metavar="--OPTION[=VALUE]",
        help="add one persistent Podman create option, e.g. --podman-arg=--group-add=keep-groups",
    )
    result.add_argument(
        "--clear-devices",
        action="store_true",
        help="clear saved device mappings on container creation or reset",
    )
    result.add_argument(
        "--clear-podman-args",
        action="store_true",
        help="clear saved additional Podman options on container creation or reset",
    )
    result.add_argument(
        "--delete-sessions",
        action="store_true",
        help="purge associated conversations too",
    )
    result.add_argument(
        "--all",
        action="store_true",
        help="purge sandbox, conversations, AND project directory",
    )
    result.add_argument(
        "-y", "--yes", action="store_true", help="skip purge confirmation"
    )
    result.add_argument(
        "--discard-guarded",
        action="store_true",
        help="discard a stopped guarded workspace without startup or final history sync (requires typed confirmation)",
    )
    result.add_argument(
        "--cleanup",
        action="store_true",
        help="review and clean up stopped workspaces whose project directories are gone",
    )
    log_config.add_launch_arguments(result)
    return result


def report_status(args):
    if __package__:
        from .status_report import collect_reports, print_report, print_tabular_report
    else:
        from status_report import collect_reports, print_report, print_tabular_report

    if args.workspace or args.project is not None:
        path, data = find_workspace(args.project, args.workspace)
        if data is None:
            raise BoxError(
                "No oc-box workspace registered here. Use 'oc-box list' or '--workspace ID'."
            )
        workspaces = [(path, data)]
    else:
        workspaces = [(path, read_json(path)) for path in workspace_paths()]

    def metrics_podman(*command, **kwargs):
        try:
            return podman(*command, **kwargs)
        except BoxError as exc:
            raise RuntimeError(str(exc)) from exc

    if workspaces:
        check_backend()
    with loading_stage("Collecting workspace resource usage"):
        report = collect_reports(
            workspaces, podman=metrics_podman, session_state=session_state
        )
    if args.json:
        print(json.dumps(report, indent=2))
    elif getattr(args, "table", False):
        print_tabular_report(report)
    else:
        print_report(report)
    return 0


def secrets_parser():
    parser = argparse.ArgumentParser(
        prog="oc-box secrets",
        description="Manage the optional host encrypted vault; values/passphrases use hidden controlling-terminal prompts, never argv/env/stdin.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Actions:\n"
            "  init     Create a new encrypted vault; never replace an existing one.\n"
            "  set      Add or replace the named secret using a masked prompt.\n"
            "  get      Verify the named secret in a masked interactive host viewer.\n"
            "  list     Unlock the vault and show credential names only.\n"
            "  remove   Remove the named secret from the vault.\n"
            "  passwd   Unlock the vault and re-encrypt it with a new passphrase."
        ),
    )
    parser.add_argument(
        "action",
        choices=("init", "set", "get", "list", "remove", "passwd"),
        help="vault operation; see action details below",
    )
    parser.add_argument(
        "name", nargs="?", help="credential environment name for set/get/remove"
    )
    parser.add_argument(
        "--min-passphrase-length",
        type=int,
        help="minimum characters for a new vault passphrase, 8..1024; init/passwd only (default: 8 unless configured)",
    )
    return parser


def secrets_command(argv):
    args = secrets_parser().parse_args(argv)
    if (args.action in ("set", "get", "remove")) != (args.name is not None):
        raise BoxError("Use a credential NAME only with secrets set/get/remove.")
    if args.min_passphrase_length is not None and args.action not in ("init", "passwd"):
        raise BoxError("--min-passphrase-length applies only to secrets init/passwd.")
    if os.environ.get("OC_BOX_CONTAINER") == "1":
        raise BoxError(
            "Manage the vault from the host, not from a development container."
        )
    try:
        options = (
            {"min_passphrase_length": args.min_passphrase_length}
            if args.min_passphrase_length is not None
            else {}
        )
        vault.manage(args.action, args.name, **options)
    except vault.VaultError as exc:
        raise BoxError(str(exc)) from exc
    return 0


def credentials_command(args):
    if os.environ.get("OC_BOX_CONTAINER") == "1":
        raise BoxError(
            "Configure workspace credentials on the host; the private host registry is not exposed here."
        )
    path, data = find_workspace(args.project, args.workspace)
    if data is None:
        raise BoxError(
            "No oc-box workspace registered here. Create it with a normal launch before selecting credentials."
        )
    with workspace_lock(path):
        selected_path, data = find_workspace(None, data["id"])
        if selected_path != path or not data:
            raise BoxError(
                "The workspace registration changed; retry with the intended workspace."
            )
        try:
            if (
                args.credential_mode
                or args.env_secret
                or args.vault_secret
                or args.clear_credentials
            ):
                migration = runtime_safeguard.entrypoint_migration
                if migration.in_progress(data):
                    raise BoxError(
                        migration.RETIRE_PENDING
                        if migration.RETIRE in data
                        else migration.PENDING
                    )
                selected = credentials.configure(
                    data,
                    mode=args.credential_mode,
                    env=args.env_secret or [],
                    secrets=args.vault_secret or [],
                    clear=args.clear_credentials,
                )
                atomic_json(path, data)
            else:
                selected = credentials.policy(data)
        except vault.VaultError as exc:
            raise BoxError(str(exc)) from exc
    print("Credential forwarding mode: " + selected["mode"])
    print("Selected environment names: " + (", ".join(selected["env"]) or "none"))
    print("Selected vault names: " + (", ".join(selected["vault"]) or "none"))
    if selected["mode"] == "env":
        print(
            "Default env-file workflow: automatic token/key and configured pass_env forwarding remains enabled."
        )
    elif selected["mode"] == "vault":
        print(
            "V2 global vault: all current entries are used at the next owning launch; their names and values remain encrypted here. V1 keeps legacy env forwarding."
        )
    print(
        "No secret values were read. Changes apply to the next normal launch, not terminal; copied config/auth and existing container secrets are independent."
    )
    return 0


def completion_parser():
    result = argparse.ArgumentParser(
        prog="oc-box completion",
        description="Write the Bash completion script to stdout without editing shell startup files.",
        epilog="To enable it in the current Bash session: source <(oc-box completion bash)",
    )
    result.add_argument(
        "shell", choices=("bash",), help="shell to generate completion for (Bash)"
    )
    return result


_LOGGING_COMMANDS = frozenset(
    {"create", "start", "reset", "stop", "sync", "terminal", "web"}
)
_LOGGING_FLAGS = (
    "--log-dir",
    "--journald",
    "--no-journald",
    "--lifecycle-diagnostics",
    "--capture-preparation",
    "--verbose",
)
_LOGGING_SCOPE_ERROR = "Launcher logging options apply only to create, start, reset, stop, sync, terminal, and web."
_WEB_ORDER_ERROR = (
    "Use 'oc-box web' first, followed by --project/--workspace/--port/--no-open."
)


def _journal_command_name(command):
    """Map create onto start in activity_log so older launchers keep reading journals."""
    return "start" if command == "create" else command


def _logging_options_requested(args):
    return (
        args.journald is not None
        or args.log_dir is not None
        or args.lifecycle_diagnostics
        or getattr(args, "capture_preparation", False)
        or args.verbose is not None
    )


def _informational_request(args):
    return any(
        getattr(args, name, False)
        for name in ("status", "version", "about", "json", "table", "reset_plan")
    )


_STATUS_TABLE_ERROR = (
    "Use --table with status, logs, doctor, preferences, or backup-info."
)
_JOURNALED_COMMANDS = frozenset(
    {
        "create",
        "start",
        "stop",
        "sync",
        "reset",
        "repair",
        "terminal",
        "web",
        "tui",
        "backup",
        "restore",
        "purge",
        "credentials",
        "secrets",
        "upgrade",
    }
)


def _validate_table_options(args):
    if getattr(args, "table", False) and (
        args.about
        or args.version
        or (args.command != "status" and not (args.command == "start" and args.status))
    ):
        raise BoxError(_STATUS_TABLE_ERROR)


def _validate_logging_options(args):
    if getattr(args, "capture_preparation", False) and (
        args.command not in ("create", "start", "reset", "sync", "web")
        or _informational_request(args)
    ):
        raise BoxError(
            "--capture-preparation applies only to create, start, reset, sync, and web."
        )
    if _logging_options_requested(args) and (
        args.command not in _LOGGING_COMMANDS or _informational_request(args)
    ):
        raise BoxError(_LOGGING_SCOPE_ERROR)


def _validate_reset_options(args):
    if args.command != "reset" and (
        getattr(args, "reset_plan", False)
        or getattr(args, "reset_recreate", False)
        or any(
            getattr(args, option, None) is not None
            for option in (
                "swap",
                "auto_pids_max",
                "auto_cpus_max",
                "auto_memory_max",
                "auto_swap_max",
            )
        )
    ):
        raise BoxError(
            "--plan, --recreate, --swap and automatic resource ceilings apply only to reset."
        )


def _validate_interrupted_repair_options(args):
    baseline = vars(parser().parse_args(["sync"]))
    accepted = {"command", "project", "workspace", "repair_interrupted"}
    if args.command != "sync" or any(
        name not in accepted and value != baseline.get(name)
        for name, value in vars(args).items()
    ):
        raise BoxError(
            "--repair-interrupted applies only to sync with optional workspace selectors."
        )


def _has_launcher_logging_flag(arguments):
    """Identify otherwise unsupported flags before journaling another command."""
    for argument in arguments:
        if argument == "--":
            break
        flag = argument.partition("=")[0]
        if flag.startswith("--") and any(
            option.startswith(flag) for option in _LOGGING_FLAGS
        ):
            return True
    return False


def _review_web_studio(web):
    # An ID lookup alone does not check the project marker or VFS identity.
    # Bind both selectors to the original registration, never a new workspace.
    requested = web.workspace
    if requested is not None and not re.fullmatch(r"[a-f0-9]{32}", requested):
        raise ValueError
    original = find_workspace(workspace_id=requested) if requested is not None else None
    project = validate_project(
        original[1]["project"] if original is not None else web.project or Path.cwd()
    )

    def select_project():
        if not stat.S_ISREG((project / MARKER).lstat().st_mode):
            raise ValueError
        return find_workspace(project)

    selected = select_project()
    if original is not None and original != selected:
        raise ValueError
    path, data = original if original is not None else selected
    if (
        path is None
        or type(data) is not dict
        or type(data.get("version")) is not int
        or data["version"] != 2
        or data.get("id") != path.parent.name
    ):
        raise ValueError
    reviewed_stop = workspace_control.observe(path)
    if reviewed_stop is None:
        # A partial control directory also reports missing-control; do not
        # pass it on as reviewed absence. The owner rechecks under its gate.
        try:
            path.with_name(workspace_control._DIRECTORY).lstat()
        except FileNotFoundError:
            pass
        else:
            raise ValueError
    if select_project() != (path, data):
        raise ValueError
    return path, data, reviewed_stop


_STUDIO_MISSING_ERROR = (
    "Optional Studio (web interface) is not installed in this oc-box release. "
    "Run 'oc-box upgrade --studio' (or reinstall with 'install.py --with-studio') "
    "to enable it. To remove an existing persistent local Studio CA without Studio "
    "installed, run 'oc-box web --ssl-remove-ca'."
)


def studio_installed(package=None):
    root = PACKAGE if package is None else Path(package)
    if __package__:
        from .installation import studio_installed as _studio_installed
    else:
        from installation import studio_installed as _studio_installed
    return _studio_installed(root)


def _web_studio(web):
    if not studio_installed():
        raise BoxError(_STUDIO_MISSING_ERROR)
    if __package__:
        from . import studio_init_offer, web_studio_installed, web_studio_guest_owner
        from .web_manager_stock_session import valid_session
    else:
        import studio_init_offer
        import web_studio_installed
        import web_studio_guest_owner
        from web_manager_stock_session import valid_session

    if not valid_session(web.session):
        raise BoxError("--session must be a valid native root session ID.")
    step = web_studio_installed.Step
    if (
        threading.current_thread() is not threading.main_thread()
        or not web_studio_guest_owner._regular_host()
    ):
        raise BoxError(step.FOREGROUND_REQUIRED.value)
    try:
        with studio_init_offer.terminal() as foreground:
            if foreground is None:
                raise BoxError(step.FOREGROUND_REQUIRED.value)
            try:
                path, data, reviewed_stop = _review_web_studio(web)
            except (
                BoxError,
                OSError,
                ValueError,
                TypeError,
                LookupError,
                RuntimeError,
            ):
                raise BoxError(step.SCOPE_UNVERIFIED.value) from None
            foreground.check()
    except (OSError, ValueError):
        raise BoxError(step.FOREGROUND_REQUIRED.value) from None
    result = web_studio_installed.run_workspace(
        sys.modules[__name__],
        path,
        data,
        web.session,
        reviewed_stop=reviewed_stop,
        read_only=web.read_only,
        send_only=web.send_only,
    )
    print(f"oc-box: {result.diagnostic}", file=sys.stderr)
    return result.exit_code


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] == "--uninstall":
        if __package__:
            from .uninstall_cli import cli
        else:
            from uninstall_cli import cli
        return cli(PACKAGE, arguments)
    if arguments and arguments[0] == "runtime-check":
        return runtime_safeguard.cli(sys.modules[__name__], arguments[1:])
    if arguments and arguments[0] == "logs":
        if __package__:
            from .logs_cli import cli
        else:
            from logs_cli import cli
        return cli(sys.modules[__name__], arguments[1:])
    if arguments and arguments[0] == "preferences":
        if __package__:
            from .workspace_preferences import cli
        else:
            from workspace_preferences import cli
        return cli(sys.modules[__name__], arguments[1:])
    if arguments and arguments[0] == "attach":
        if __package__:
            from .attachments import cli
        else:
            from attachments import cli
        return cli(sys.modules[__name__], arguments[1:])
    if arguments and arguments[0] == "share":
        if __package__:
            from .sharing import cli
        else:
            from sharing import cli
        return cli(sys.modules[__name__], arguments[1:])
    if arguments and arguments[0] == "tui":
        if __package__:
            from .tui import cli
        else:
            from tui import cli
        return cli(sys.modules[__name__], arguments[1:])
    if arguments and arguments[0] == "completion":
        completion_parser().parse_args(arguments[1:])
        print((APP / "completions/oc-box").read_text(), end="")
        return 0
    if arguments and arguments[0] == "addon":
        if __package__:
            from .workspace_preferences import addon_cli
        else:
            from workspace_preferences import addon_cli
        return addon_cli(sys.modules[__name__], arguments[1:])
    if arguments and arguments[0] == "doctor":
        return dependencies.cli(arguments[1:])
    if arguments and arguments[0] in ("backup", "backup-info", "restore"):
        if __package__:
            from .backups import BackupError, cli
        else:
            from backups import BackupError, cli
        try:
            return cli(sys.modules[__name__], arguments)
        except BackupError as exc:
            raise BoxError(str(exc)) from exc
    if arguments and arguments[0] == "secrets":
        return secrets_command(arguments[1:])
    if arguments and arguments[0] == "web":
        web = workspace_service.parse_web_args(arguments[1:])
        if os.environ.get("OC_BOX_CONTAINER") == "1":
            raise BoxError(
                "Run 'oc-box web' from a host terminal; host workspace services are not exposed inside containers."
            )
        if not web.ssl_remove_ca and not studio_installed():
            raise BoxError(_STUDIO_MISSING_ERROR)
        if web.ssl_install_ca or web.ssl_remove_ca:
            disallowed = (
                web.ssl
                or web.ssl_persistent_ca
                or web.ssl_self_signed
                or web.ssh
                or web.ssh_host is not None
                or web.remote_oc_box is not None
                or web.project is not None
                or web.workspace is not None
                or web.session is not None
                or web.port != 0
                or web.no_open
                or web.read_only
                or web.send_only
                or web.no_vault
                or web.live_history_sync is not None
                or web.live_history_sync_sidebar is not None
            )
            if disallowed:
                raise BoxError(
                    "--ssl-install-ca and --ssl-remove-ca are standalone host commands and "
                    "cannot be combined with Studio launch or SSH options."
                )
            if __package__:
                from . import web_ssl
            else:
                import web_ssl
            try:
                if web.ssl_install_ca:
                    web_ssl.ensure_not_registered_project(
                        sys.modules[__name__], web_ssl.studio_ca_dir().parent
                    )
                    res = web_ssl.install_local_ca()
                    verb = "Created" if res.created else "Verified existing"
                    print(
                        f"{verb} passphrase-encrypted, .localhost-constrained local Studio CA: "
                        f"{res.ca_cert_path}"
                    )
                    if res.trusted_stores:
                        print(
                            f"Installed CA trust into {len(res.trusted_stores)} browser NSS database(s)."
                        )
                        print(
                            "Run 'oc-box web --ssl --ssl-persistent-ca' to use this persistent CA "
                            "(restart your browser if needed)."
                        )
                    elif not res.certutil_available:
                        hint = web_ssl.missing_tools_hint(["certutil"])
                        print(
                            "WARNING: System 'certutil' was not found on PATH, so browser NSS "
                            f"databases were not modified automatically. {hint}"
                        )
                        print(
                            f"Import {res.ca_cert_path} into your browser Authorities settings "
                            "(or install certutil and re-run 'oc-box web --ssl-install-ca')."
                        )
                    else:
                        print(
                            "WARNING: No initialized Chromium/Brave/Firefox NSS databases were found under your home directory."
                        )
                        print(
                            f"Open your browser once and re-run 'oc-box web --ssl-install-ca', or "
                            f"import {res.ca_cert_path} into your browser Authorities settings."
                        )
                else:
                    res = web_ssl.remove_local_ca()
                    if not res.removed_ca:
                        print("No persistent local Studio CA was installed.")
                        if not res.certutil_available:
                            hint = web_ssl.missing_tools_hint(["certutil"])
                            print(
                                f"WARNING: System 'certutil' was not found on PATH; could not check browser NSS stores. {hint}"
                            )
                    else:
                        print("Removed private local Studio CA files.")
                        if res.untrusted_stores:
                            print(
                                f"Removed CA trust from {len(res.untrusted_stores)} browser NSS database(s)."
                            )
                        elif not res.certutil_available:
                            hint = web_ssl.missing_tools_hint(["certutil"])
                            print(
                                "WARNING: System 'certutil' was not found on PATH; remove "
                                f"'oc-box Studio Local CA' manually in browser settings or install certutil ({hint})."
                            )
            except web_ssl.WebSSLError as exc:
                raise BoxError(str(exc)) from None
            return 0
        if (web.ssl_persistent_ca or web.ssl_self_signed) and not web.ssl:
            raise BoxError(
                "--ssl-persistent-ca and --ssl-self-signed apply only with '--ssl'."
            )
        if web.ssl_persistent_ca and (web.ssh or web.ssh_host is not None):
            raise BoxError(
                "--ssl-persistent-ca applies only to local 'oc-box web --ssl' launches."
            )
        if not 0 <= web.port <= 65535:
            raise BoxError("--port must be 0 (automatic) or 1..65535.")
        if web.session is not None and not valid_session_id(web.session):
            raise BoxError("--session must be a valid native session ID.")
        if web.remote_oc_box is not None and web.ssh_host is None:
            raise BoxError(
                "--remote-oc-box applies only with 'oc-box web --ssh-host DEST'."
            )
        if web.ssh_host is not None:
            if __package__:
                from . import web_ssh
            else:
                import web_ssh
            try:
                return web_ssh.run_ssh_web(sys.modules[__name__], web)
            except web_ssh.WebSSHError as exc:
                raise BoxError(str(exc)) from None
        raw_port_hints = os.environ.pop("OC_BOX_SSH_PORT_HINTS", None)
        raw_ssh_nonce = os.environ.pop("OC_BOX_SSH_NONCE", None)
        port_hints = None
        ssh_nonce = None
        if web.ssh and (raw_port_hints or raw_ssh_nonce):
            if __package__:
                from . import web_ssh
            else:
                import web_ssh
            if raw_port_hints:
                port_hints = web_ssh.parse_port_hints(raw_port_hints)
            if raw_ssh_nonce:
                ssh_nonce = web_ssh.parse_nonce(raw_ssh_nonce)
        selectors = (
            ["--workspace", web.workspace]
            if web.workspace
            else ["--project", str(web.project or Path.cwd())]
        )
        args = parser().parse_args(["start", *selectors])
        args.command, args.port = "web", web.port
        args.no_open = web.no_open or web.ssh
        args.web_ssh = web.ssh
        args.web_ssl = web.ssl
        args.web_ssl_ca_mode = (
            "self-signed"
            if (web.ssl_self_signed or web.ssh)
            else "persistent-ca"
            if web.ssl_persistent_ca
            else "ephemeral-ca"
        )
        args._web_ssh_port_hints = port_hints
        args._web_ssh_nonce = ssh_nonce
        args.web_session = web.session
        args.web_read_only = web.read_only
        args.web_send_only = web.send_only
        args.no_vault = web.no_vault
        args.live_history_sync = web.live_history_sync
        args.live_history_sync_sidebar = web.live_history_sync_sidebar
        args.log_dir = web.log_dir
        args.journald = web.journald
        args.lifecycle_diagnostics = web.lifecycle_diagnostics
        args.capture_preparation = web.capture_preparation
        args.verbose = web.verbose
        if web.ssl:
            if __package__:
                from . import web_ssl
            else:
                import web_ssl
            try:
                web_ssl.require_openssl(
                    also_check_certutil=(args.web_ssl_ca_mode == "ephemeral-ca")
                )
            except web_ssl.WebSSLError as error:
                raise BoxError(str(error)) from None
        workspace_service.preflight_port(web.port)
    else:
        args = parser().parse_args(argv)
    _validate_logging_options(args)
    with startup_output.invocation():
        if _logging_options_requested(args) and lifecycle_output.command_name() is None:
            # Direct callers may explicitly select CLI behavior. Without options,
            # source-bound harnesses retain the legacy console renderer.
            with (
                log_config.overrides(directory=args.log_dir, journald=args.journald),
                lifecycle_output.invocation(
                    _journal_command_name(args.command),
                    verbose=args.lifecycle_diagnostics,
                    console_level=args.verbose,
                    capture_preparation=args.capture_preparation,
                ),
            ):
                return _main_command(args, argv)
        return _main_command(args, argv)


def _validate_web_release(args, version):
    if opencode_compat.major(version) != 2:
        raise BoxError(
            "'oc-box web' requires OpenCode 2.x; use the native TUI with 1.x."
        )
    if __package__:
        from . import web_studio_compat
    else:
        import web_studio_compat
    if not web_studio_compat.is_supported_studio_version(version):
        raise BoxError(
            "'oc-box web' requires a canonical stable OpenCode 2.x release for Studio."
        )


def _stop_guard_binding(path, data):
    migration = runtime_safeguard.entrypoint_migration
    durable = tuple(
        (key, data[key])
        for key in (migration.FIELD, migration.RETIRE, migration.RECEIPT)
        if key in data
    )
    return durable, runtime_safeguard.guard_stamp(sys.modules[__name__], path)


def _stop_selected(path, data, *, admitted=False, guard_binding=None):
    selected, current = find_workspace(None, data["id"])
    if selected != path or not current:
        raise BoxError("The workspace registration changed; no substitute was stopped.")
    migration = runtime_safeguard.entrypoint_migration
    changed = "The guarded stop binding changed; no substitute was stopped."
    if (
        guard_binding is not None
        and _stop_guard_binding(path, current) != guard_binding
    ):
        raise BoxError(changed)
    if migration.graceful_pending(current) is True:
        raise BoxError(migration.GRACEFUL_PENDING)
    if migration.FIELD in current:
        raise BoxError(migration.PENDING)
    data = current
    record = runtime_safeguard.load(sys.modules[__name__], path)
    if guard_binding is not None and (
        (record is None) != (guard_binding[1] is None)
        or runtime_safeguard.guard_stamp(sys.modules[__name__], path)
        != guard_binding[1]
    ):
        raise BoxError(changed)
    if migration.RETIRE in data:
        if not admitted:
            raise BoxError(
                "Staged replacement stop was not admitted; no substitute was stopped."
            )
        migration.stop_staged(
            sys.modules[__name__],
            data,
            guarded_candidate=record.container if record is not None else None,
        )
        return
    elif record:
        if not admitted:
            raise BoxError("Guarded stop was not admitted; no substitute was stopped.")
        # Stop the same owned object without depending on optional devices,
        # native startup, or hardware access.
        env = migration.engine_environment(sys.modules[__name__])
        migration.require_local_engine(sys.modules[__name__], env)
        info = inspect_owned(data, local_only=True, env=env, private=True, timeout=15)
        if not info or info.get("Id") != record.container:
            raise BoxError(
                "The guarded container identity changed; no substitute was stopped."
            )
        if info["State"]["Running"]:
            with _live_limit_transition_gate(data):
                podman(
                    "--remote=false",
                    "stop",
                    "--time",
                    "10",
                    record.container,
                    capture=True,
                    private=True,
                    timeout=15,
                    env=env,
                )
        final = inspect_owned(
            {**data, "container": record.container},
            local_only=True,
            env=env,
            private=True,
            timeout=15,
        )
        if (
            not final
            or final.get("Id") != record.container
            or not migration._stopped(
                final, ("created", "configured", "exited", "stopped")
            )
        ):
            raise BoxError(
                "Could not verify the guarded workspace stopped on its local engine."
            )
        return
    if migration.durable_registry(data):
        raise BoxError("The guarded stop record is missing; no substitute was stopped.")
    if admitted:
        stop_container(data, timeout=30)
    else:
        stop_container(data)


@contextlib.contextmanager
def _ordinary_registry_route(
    path, workspace_id, command, *, registration=None, selected=None, read_only=False
):
    if __package__:
        from . import web_studio_guest_durable_fence as guest_fence
    else:
        import web_studio_guest_durable_fence as guest_fence

    def refusal():
        route = "start/stop" if command in ("start", "stop") else command
        return BoxError(
            f"Ordinary {route} refused: the managed Studio guest fence is "
            "present or workspace identity could not be verified. "
            "Keep the original owner and state; inspect the workspace on the host."
        )

    try:
        with guest_fence.ordinary_route(
            path,
            workspace_id,
            registration=registration,
            allow_equal_registration_replacement=(
                command == "stop" and registration is not None
            ),
            read_only=read_only,
        ) as check_route:
            if selected is not None and selected() is not True:
                raise guest_fence.GuestFenceError()

            def recheck():
                try:
                    check_route()
                except guest_fence.GuestFenceError:
                    raise refusal() from None

            recheck()
            yield recheck
    except guest_fence.GuestFenceError:
        raise refusal() from None


def _ordinary_workspace_route(path, data, command, *, read_only=False):
    return _ordinary_registry_route(
        path, data.get("id"), command, registration=data, read_only=read_only
    )


@contextlib.contextmanager
def _bulk_purge_route(path):
    if __package__:
        from . import web_studio_guest_durable_fence as guest_fence
    else:
        import web_studio_guest_durable_fence as guest_fence

    def require_selected_registry():
        if path.parent.parent != state_root() / "workspaces":
            raise guest_fence.GuestFenceError()

    try:
        require_selected_registry()
        with guest_fence.bulk_purge_route(path) as check_catalog:

            def recheck():
                try:
                    require_selected_registry()
                    check_catalog()
                except guest_fence.GuestFenceError:
                    raise _bulk_purge_refusal() from None

            yield recheck
    except guest_fence.GuestFenceError:
        raise _bulk_purge_refusal() from None


def _bulk_purge_refusal():
    return BoxError(
        "Ordinary purge refused: --all requires a verified registry with no "
        "managed Studio guest fence. Keep the original owner and state; "
        "inspect the workspaces on the host."
    )


def _same_invalid_registration(path, select):
    try:
        select()
    except _InvalidWorkspaceRegistration as error:
        return error.path == path
    return False


def _stop_v2(path, data, *, before_effects=None):
    if before_effects is None:
        with _ordinary_workspace_route(path, data, "stop") as recheck:
            return _stop_v2(path, data, before_effects=recheck)
    binding = _stop_guard_binding(path, data)
    guarded = bool(binding[0]) or binding[1] is not None
    if not guarded:
        verified_standalone = is_standalone(data) and data.get("verify_runtime") is True
        with loading_stage("Checking rootless Podman", stage="backend"):
            check_backend(
                **(
                    {"env": maintenance_host_env(), "local_only": True}
                    if verified_standalone
                    else {}
                )
            )
    stopped = False
    try:
        # Publish before reading the independent runtime sidecar. A pending
        # replacement must never cancel a stop request.
        before_effects()
        workspace_control.request_stop(path)
        with workspace_control.admission(path, timeout=45):
            before_effects()
            _stop_selected(path, data, admitted=True, guard_binding=binding)
            stopped = True
            workspace_control.require_certain(path)
    except workspace_control.ControlError as exc:
        # Best effort remains available only for a still-ordinary target.
        if not stopped and not guarded:
            before_effects()
            _stop_selected(path, data, guard_binding=binding)
        raise BoxError(str(exc)) from None


def _reset_request(path, data, args):
    box = sys.modules[__name__]
    if data.get("version") != 2:
        raise BoxError("Reset requires a supported workspace registration.")
    if is_standalone(data) and (
        getattr(args, "live_history_sync", None) is not None
        or getattr(args, "live_history_sync_sidebar", None) is not None
    ):
        raise BoxError("Standalone workspaces do not sync session history to the host.")
    if data.get("restore_incomplete"):
        raise BoxError(
            "This workspace restore did not finish. Preserve its recovery staging before retrying into a new destination."
        )
    migration = runtime_safeguard.entrypoint_migration
    if migration.FIELD in data:
        raise BoxError(migration.PENDING)
    if migration.RETIRE in data:
        raise BoxError(migration.RETIRE_PENDING)
    if (
        migration.RECEIPT in data
        or runtime_safeguard.load(box, path) is not None
        or data.get("slot_volume")
    ):
        raise BoxError(
            "Reset is unavailable on a runtime-guarded workspace. Use guarded start or sync with the admitted version, or back up the workspace."
        )
    current_path, _ = find_workspace(data["project"])
    if current_path != path:
        raise BoxError(
            "Project marker does not match the selected workspace; refusing to reset it. Use 'oc-box --status' to select the current workspace."
        )
    request = workspace_reset.request(box, args, data)
    intent = workspace_reset.pending(box, path, data)
    if (
        intent is not None
        and not args.reset_plan
        and (request.mode != "fixed" or request.limits != intent["limits"])
    ):
        raise BoxError(workspace_reset.PENDING_MESSAGE)
    if request.preferences:
        saved = workspace_ui_preferences(path, data)
        if (
            request.mode in ("client", "recreate", "recreate-required")
            and "host_clipboard_symlinks" in request.preferences
            and not request.preferences.get(
                "host_clipboard", saved.get("host_clipboard", False)
            )
        ):
            raise BoxError(
                "Clipboard symlink options require --host-clipboard or a saved enabled preference on a native launch."
            )
    if getattr(args, "live_history_sync_sidebar", None) is not None:
        if __package__:
            from . import workspace_preferences
        else:
            import workspace_preferences
        saved = workspace_ui_preferences(path, data)
        effective = (
            saved.get(
                "live_history_sync",
                workspace_preferences.DEFAULT_LIVE_HISTORY_SYNC,
            )
            if args.live_history_sync is None
            else args.live_history_sync
        )
        if not effective:
            raise BoxError(
                "Live history sync sidebar options require --live-history-sync or a saved enabled preference."
            )
    if args.host_file_open is True and request.settings.get(
        "podman_args", data.get("podman_args")
    ):
        raise BoxError("--host-file-open cannot be used with custom Podman arguments.")
    return request, intent


def _reset_without_launch(path, data, args, request):
    box = sys.modules[__name__]
    if os.environ.get("OC_BOX_CONTAINER") == "1":
        raise BoxError("Run 'oc-box reset' from the host.")
    lifecycle_output.bind_workspace(data["id"])
    if request.mode == "preferences":
        workspace_reset.save_preferences(box, path, data, request)
        return 0
    if request.mode == "policy":
        workspace_reset.save_policy(box, path, request)
        return 0
    if request.mode == "opencode-version":
        with workspace_lock(path):
            selected, data = find_workspace(None, data["id"])
            if selected != path or not data:
                raise BoxError(
                    "The workspace registration changed; retry with the intended workspace."
                )
            rechecked, _ = _reset_request(path, data, args)
            if request != rechecked:
                raise BoxError(
                    "The reset plan changed during selection; retry after reviewing 'oc-box reset --plan'."
                )
            return workspace_reset.apply_opencode_version(box, path, data, request)
    with workspace_lock(path):
        selected, data = find_workspace(None, data["id"])
        if selected != path or not data:
            raise BoxError(
                "The workspace registration changed; retry with the intended workspace."
            )
        rechecked, intent = _reset_request(path, data, args)
        if request != rechecked:
            raise BoxError(
                "The reset plan changed during selection; retry after reviewing 'oc-box reset --plan'."
            )
        return workspace_reset.apply_fixed(box, path, data, request, intent)


def _validate_standalone_options(args):
    standalone = bool(getattr(args, "standalone", False))
    seed_config = bool(getattr(args, "seed_config", False))
    no_start = bool(getattr(args, "no_start", False))
    opencode_version = getattr(args, "opencode_version", None)
    verify_runtime = getattr(args, "verify_runtime", None)
    if (standalone or seed_config or no_start) and args.command != "create":
        raise BoxError(
            "--standalone, --seed-config, and --no-start apply only to 'oc-box create'."
        )
    if seed_config and not standalone:
        raise BoxError("--seed-config applies only to 'oc-box create --standalone'.")
    if verify_runtime is not None:
        if args.command == "create":
            if not standalone or verify_runtime is False:
                raise BoxError(
                    "--verify-runtime applies only to 'oc-box create --standalone' (use --no-verify-runtime with 'oc-box reset')."
                )
        elif args.command != "reset":
            raise BoxError(
                "--verify-runtime/--no-verify-runtime apply only to 'oc-box create --standalone' or 'oc-box reset' on a standalone workspace."
            )
    if opencode_version is not None:
        if args.command == "create":
            if not standalone:
                raise BoxError(
                    "--opencode-version applies only to standalone workspaces ('oc-box create --standalone')."
                )
        elif args.command != "reset":
            raise BoxError(
                "--opencode-version applies only to 'oc-box create --standalone' or 'oc-box reset' on a standalone workspace."
            )
        args.opencode_version = validate_standalone_version(opencode_version)
        if verify_runtime is True and opencode_compat.major(args.opencode_version) != 2:
            raise BoxError("--verify-runtime requires native OpenCode 2.x.")
    if args.command != "create":
        return
    if any(
        (
            args.status,
            args.about,
            args.version,
            args.json,
            getattr(args, "table", False),
            args.workspace,
            args.resume,
            args.import_session,
            args.all,
            args.delete_sessions,
            args.yes,
            args.maintenance,
            args.persisted,
            getattr(args, "repair_interrupted", False),
            getattr(args, "repair_private_home", False),
            getattr(args, "cleanup", False),
            getattr(args, "discard_guarded", False),
            args.check,
            args.upgrade_force,
            args.upgrade_rollback,
            args.upgrade_prune,
            args.auto_update is not None,
            args.update_channel is not None,
            args.upgrade_vault,
            args.upgrade_without_vault,
            args.upgrade_tui,
            args.upgrade_without_tui,
            args.upgrade_studio,
            args.upgrade_without_studio,
            args.credential_mode,
            args.env_secret,
            args.vault_secret,
            args.clear_credentials,
        )
    ):
        raise BoxError("Unsupported option for 'create'; see 'oc-box create --help'.")
    if standalone:
        if any(
            (
                getattr(args, "runtime_guard", False),
                getattr(args, "runtime_slots", False),
                getattr(args, "convert_legacy_container", False),
                getattr(args, "rebuild_legacy_container", False),
            )
        ):
            raise BoxError(
                "Standalone workspaces manage their own in-container OpenCode runtime and cannot use --runtime-guard or --runtime-slots."
            )
        if (
            getattr(args, "live_history_sync", None) is not None
            or getattr(args, "live_history_sync_sidebar", None) is not None
        ):
            raise BoxError(
                "Standalone workspaces do not sync session history to the host."
            )
    args._create_only = True
    args._create_standalone = standalone
    args._create_seed_config = seed_config
    args._create_no_start = no_start
    args.command = "start"


def _main_command(args, argv):
    _validate_reset_options(args)
    _validate_standalone_options(args)
    if getattr(args, "repair_interrupted", False):
        _validate_interrupted_repair_options(args)
        if __package__:
            from . import interrupted_repair
        else:
            import interrupted_repair
        return interrupted_repair.guide(sys.modules[__name__], args)
    if getattr(args, "repair_private_home", False) and (
        args.command != "repair" or not args.workspace or args.project is not None
    ):
        raise BoxError(
            "--private-home requires 'oc-box repair --workspace WORKSPACE_ID'."
        )
    if getattr(args, "repair_private_home", False) and (
        sys.platform != "linux"
        or os.geteuid() == 0
        or os.environ.get("OC_BOX_CONTAINER") == "1"
        or os.path.lexists("/.dockerenv")
        or os.path.lexists("/run/.containerenv")
    ):
        raise BoxError("Run private-home repair on the host as your regular user.")
    if getattr(args, "cleanup", False):
        baseline = vars(parser().parse_args(["purge"]))
        if args.command != "purge" or any(
            name not in ("command", "cleanup") and value != baseline.get(name)
            for name, value in vars(args).items()
        ):
            raise BoxError("Use 'oc-box purge --cleanup' with no other options.")
        if __package__:
            from . import stale_cleanup
        else:
            import stale_cleanup

        return stale_cleanup.cleanup(sys.modules[__name__])
    if getattr(args, "discard_guarded", False):
        baseline = vars(parser().parse_args(["purge"]))
        allowed = {"command", "workspace", "discard_guarded"}
        if (
            args.command != "purge"
            or not args.workspace
            or any(
                name not in allowed and value != baseline.get(name)
                for name, value in vars(args).items()
            )
        ):
            raise BoxError(
                "Use 'oc-box purge --workspace WORKSPACE_ID --discard-guarded' "
                "with no other options; typed confirmation cannot be skipped."
            )
        if __package__:
            from . import guarded_discard
        else:
            import guarded_discard
        return guarded_discard.discard(sys.modules[__name__], args.workspace)
    if getattr(args, "persisted", False) and (
        args.command != "sync"
        or args.status
        or args.about
        or args.version
        or args.json
        or any(
            (
                args.distro,
                args.cpus,
                args.memory,
                args.pids_limit is not None,
                args.device,
                args.podman_arg,
                args.clear_devices,
                args.clear_podman_args,
                args.new,
                args.resume,
                args.import_session,
                args.model,
            )
        )
    ):
        raise BoxError(
            "--persisted applies only to sync without setup, resource or session changes."
        )
    owning_start_option = next(
        (
            option
            for option in (
                "runtime_guard",
                "convert_legacy_container",
                "rebuild_legacy_container",
            )
            if getattr(args, option, False)
        ),
        None,
    )
    if owning_start_option and (
        args.command != "start"
        or args.status
        or args.about
        or args.version
        or args.json
    ):
        raise BoxError(
            f"--{owning_start_option.replace('_', '-')} applies only to owning start on a registered workspace."
        )
    if getattr(args, "runtime_slots", False):
        if (
            args.command != "start"
            or args.status
            or args.about
            or args.version
            or args.json
        ):
            raise BoxError("--runtime-slots applies only to owning start.")
        if getattr(args, "convert_legacy_container", False) or getattr(
            args, "rebuild_legacy_container", False
        ):
            raise BoxError(
                "--runtime-slots cannot be combined with legacy container conversion or rebuild."
            )
        if getattr(args, "import_session", None):
            raise BoxError("--runtime-slots cannot be used with --import-session.")
        if getattr(args, "device", None) or getattr(args, "clear_devices", False):
            raise BoxError(
                "--runtime-slots cannot be used with --device or --clear-devices."
            )
        if getattr(args, "podman_arg", None) or getattr(
            args, "clear_podman_args", False
        ):
            raise BoxError(
                "--runtime-slots cannot be used with --podman-arg or --clear-podman-args."
            )
        if args.distro and distro_name(args.distro) == "alpine":
            raise BoxError("--runtime-slots does not support Alpine.")
    if args.command == "runtime-check":
        raise BoxError("Use 'oc-box runtime-check VERSION' with no workspace options.")
    _validate_table_options(args)
    lifecycle_output.bind_command(args.command)
    if args.command == "logs":
        raise BoxError("Use 'oc-box logs' first, followed by its filters; see --help.")
    if (
        args.upgrade_vault
        or args.upgrade_without_vault
        or args.upgrade_tui
        or args.upgrade_without_tui
        or args.upgrade_studio
        or args.upgrade_without_studio
    ) and args.command != "upgrade":
        raise BoxError(
            "--vault, --without-vault, --tui, --without-tui, --studio and --without-studio apply only to upgrade."
        )
    if args.command == "tui":
        raise BoxError(
            "Use 'oc-box tui' first, followed by its workspace selectors/options; see 'oc-box tui --help'."
        )
    if args.command == "share":
        raise BoxError(
            "Use 'oc-box share PATH' first, followed by its workspace selector; see --help."
        )
    if args.command == "attach":
        raise BoxError(
            "Use 'oc-box attach' first, followed by PATH or --broker and --session; see 'oc-box attach --help'."
        )
    if args.command == "preferences":
        raise BoxError(
            "Use 'oc-box preferences' first, followed by its workspace selector."
        )
    if args.command == "web" and not hasattr(args, "port"):
        raise BoxError(_WEB_ORDER_ERROR)
    if args.maintenance and args.command != "terminal":
        raise BoxError("--maintenance applies only to terminal.")
    if args.image_preview is not None and (
        args.command not in ("start", "reset")
        or args.status
        or args.about
        or args.version
        or args.json
    ):
        raise BoxError(
            "--image-preview and --no-image-preview apply only to an owning start/reset TUI launch."
        )
    if getattr(args, "host_file_open", None) is not None and (
        args.command not in ("start", "reset")
        or args.status
        or args.about
        or args.version
        or args.json
    ):
        raise BoxError(
            "--host-file-open/--no-host-file-open apply only to native start/reset TUI clients."
        )
    if args.command != "reset":
        validate_host_file_open(args)
    if args.host_drop is not None and (
        args.command not in ("start", "reset")
        or args.status
        or args.about
        or args.version
        or args.json
    ):
        raise BoxError(
            "--host-drop/--no-host-drop apply only to native start/reset TUI clients."
        )
    if args.command != "reset" and args.host_drop is True:
        validate_host_drop()
    if (
        args.host_clipboard is not None or args.host_clipboard_symlinks is not None
    ) and (
        args.command not in ("start", "reset")
        or args.status
        or args.about
        or args.version
        or args.json
    ):
        raise BoxError(
            "Host clipboard options apply only to native start/reset TUI clients."
        )
    if args.command != "reset":
        configure_host_clipboard(args)
    if args.no_vault and (
        args.command not in ("start", "reset", "web")
        or args.status
        or args.about
        or args.version
        or args.json
    ):
        raise BoxError(
            "--no-vault applies only to an owning OpenCode 2.x start/reset/web launch."
        )
    if (
        getattr(args, "live_history_sync", None) is not None
        or getattr(args, "live_history_sync_sidebar", None) is not None
    ) and (
        args.command not in ("start", "reset", "web")
        or args.status
        or args.about
        or args.version
        or args.json
    ):
        raise BoxError(
            "--live-history-sync/--no-live-history-sync and sidebar options apply only to an owning OpenCode 2.x start/reset/web launch."
        )
    if (
        getattr(args, "live_history_sync", None) is False
        and getattr(args, "live_history_sync_sidebar", None) is not None
    ):
        raise BoxError(
            "Live history sync sidebar options require --live-history-sync or a saved enabled preference."
        )
    if getattr(args, "features_sidebar", None) is not None and (
        args.command not in ("start", "reset")
        or args.status
        or args.about
        or args.version
        or args.json
    ):
        raise BoxError(
            "--features-sidebar/--no-features-sidebar apply only to native OpenCode 2.x start/reset launches."
        )
    if args.command == "completion":
        raise BoxError("Use 'oc-box completion bash' with no workspace options.")
    if args.command == "addon":
        raise BoxError("Use 'oc-box addon' first; see its --help.")
    if args.command == "doctor":
        raise BoxError(
            "Use 'oc-box doctor' first, followed by --json, --table or --feature; see its --help."
        )
    if args.command in ("backup", "backup-info", "restore"):
        raise BoxError(
            "Use 'oc-box backup|backup-info|restore' first, followed by that command's options; see its --help."
        )
    if args.command == "secrets":
        raise BoxError("Use 'oc-box secrets ACTION [NAME]' with no workspace options.")
    credential_options = bool(
        args.credential_mode
        or args.env_secret
        or args.vault_secret
        or args.clear_credentials
    )
    if credential_options and args.command != "credentials":
        raise BoxError(
            "Credential selection options apply only to 'oc-box credentials'."
        )
    if args.command == "credentials":
        if any(
            (
                args.status,
                args.json,
                args.about,
                args.version,
                args.check,
                args.upgrade_force,
                args.upgrade_rollback,
                args.upgrade_prune,
                args.auto_update is not None,
                args.update_channel is not None,
                args.distro,
                args.new,
                args.resume,
                args.import_session,
                args.model,
                args.cpus,
                args.memory,
                args.pids_limit is not None,
                args.device,
                args.podman_arg,
                args.clear_devices,
                args.clear_podman_args,
                args.all,
                args.delete_sessions,
                args.yes,
            )
        ):
            raise BoxError(
                "Credentials accepts only workspace selectors and credential-selection options."
            )
        return credentials_command(args)
    if (
        args.check
        or args.upgrade_force
        or args.upgrade_rollback
        or args.upgrade_prune
        or args.auto_update is not None
        or args.update_channel is not None
    ) and args.command != "upgrade":
        raise BoxError(
            "--check, --force, --rollback, --prune, --auto-update, --stable and --devel apply only to upgrade."
        )
    if args.command == "upgrade":
        if any(
            (
                args.project is not None,
                args.workspace,
                args.distro,
                args.new,
                args.resume,
                args.import_session,
                args.model,
                args.cpus,
                args.memory,
                args.pids_limit is not None,
                args.device,
                args.podman_arg,
                args.clear_devices,
                args.clear_podman_args,
                args.all,
                args.delete_sessions,
                args.yes,
                args.status,
                args.json,
                args.about,
                args.version,
            )
        ):
            raise BoxError(
                "Upgrade accepts only --check, --force, --rollback, --prune, --stable/--devel, --vault/--without-vault, --tui/--without-tui, --studio/--without-studio or --auto-update on/off."
            )
        if args.auto_update is not None and (
            args.check
            or args.upgrade_force
            or args.upgrade_rollback
            or args.upgrade_prune
            or args.update_channel is not None
            or args.upgrade_vault
            or args.upgrade_without_vault
            or args.upgrade_tui
            or args.upgrade_without_tui
            or args.upgrade_studio
            or args.upgrade_without_studio
        ):
            raise BoxError(
                "--auto-update cannot be combined with --check, --force, --rollback, --prune, --stable, --devel, --vault/--without-vault, --tui/--without-tui or --studio/--without-studio."
            )
        if args.upgrade_rollback and (
            args.upgrade_force
            or args.upgrade_prune
            or args.update_channel is not None
            or args.upgrade_vault
            or args.upgrade_without_vault
            or args.upgrade_tui
            or args.upgrade_without_tui
            or args.upgrade_studio
            or args.upgrade_without_studio
        ):
            raise BoxError(
                "--rollback cannot be combined with --force, --prune, --stable, --devel, --vault/--without-vault, --tui/--without-tui or --studio/--without-studio."
            )
        if args.upgrade_prune and (
            args.upgrade_force
            or args.upgrade_rollback
            or args.update_channel is not None
            or args.upgrade_vault
            or args.upgrade_without_vault
            or args.upgrade_tui
            or args.upgrade_without_tui
            or args.upgrade_studio
            or args.upgrade_without_studio
        ):
            raise BoxError(
                "--prune cannot be combined with --force, --rollback, --stable, --devel, --vault/--without-vault, --tui/--without-tui or --studio/--without-studio."
            )
        if args.check and args.upgrade_force:
            raise BoxError("--check and --force cannot be combined.")
        if os.environ.get("OC_BOX_CONTAINER") == "1":
            raise BoxError(
                "Run 'oc-box upgrade' on the host; the container cannot update its host launcher."
            )
        if os.geteuid() == 0:
            raise BoxError(
                "Run oc-box upgrade as your regular host user, without sudo."
            )
        if __package__:
            from .updater import (
                UpdateError,
                package_managed,
                package_upgrade_message,
                prune,
                rollback,
                update_settings,
                upgrade,
            )
        else:
            from updater import (
                UpdateError,
                package_managed,
                package_upgrade_message,
                prune,
                rollback,
                update_settings,
                upgrade,
            )

        if args.auto_update is not None and package_managed(APP):
            if args.auto_update == "on":
                raise BoxError(
                    package_upgrade_message(APP)
                    + " GitHub automatic updates cannot manage a Python-package installation."
                )
            print(package_upgrade_message(APP))
            return 0
        try:
            if args.auto_update is not None:
                update_settings(args.auto_update == "on")
                return 0
            if args.upgrade_rollback:
                rollback(APP, check=args.check)
                return 0
            if args.upgrade_prune:
                prune(APP, check=args.check)
                return 0
            upgrade(
                APP,
                check=args.check,
                channel=args.update_channel,
                with_vault=args.upgrade_vault,
                with_tui=args.upgrade_tui,
                **({"with_studio": True} if args.upgrade_studio else {}),
                **({"without_vault": True} if args.upgrade_without_vault else {}),
                **({"without_tui": True} if args.upgrade_without_tui else {}),
                **({"without_studio": True} if args.upgrade_without_studio else {}),
                **({"force": True} if args.upgrade_force else {}),
            )
        except UpdateError as exc:
            raise BoxError(str(exc)) from exc
        return 0
    if args.about or args.version:
        if (
            args.command != "start"
            or args.json
            or args.import_session
            or args.new
            or args.resume
            or args.all
            or args.delete_sessions
            or args.yes
            or args.device
            or args.podman_arg
            or args.clear_devices
            or args.clear_podman_args
            or args.project is not None
            or args.workspace
            or args.distro
            or args.cpus
            or args.memory
            or args.pids_limit is not None
            or args.model
        ):
            raise BoxError(
                "--about and --version cannot be combined with workspace commands."
            )
        if __package__:
            from .version_info import about_text, get_version_info
        else:
            from version_info import about_text, get_version_info

        print(
            about_text(APP)
            if args.about
            else "oc-box " + get_version_info(APP)["version"]
        )
        return 0
    if args.status:
        if args.command not in ("start", "status"):
            raise BoxError("--status cannot be combined with another command.")
        args.command = "status"
    if args.json and args.command != "status":
        raise BoxError("--json applies only to --status/status.")
    if args.command == "status":
        if (
            args.new
            or args.resume
            or args.import_session
            or args.distro
            or args.cpus
            or args.memory
            or args.pids_limit is not None
            or args.all
            or args.delete_sessions
            or args.yes
            or args.model
            or args.device
            or args.podman_arg
            or args.clear_devices
            or args.clear_podman_args
        ):
            raise BoxError(
                "Status accepts only --project, --workspace, --json or --table."
            )
        return report_status(args)
    args.project = args.project or Path.cwd()
    if args.command in ("repair", "terminal") and (
        args.new
        or args.resume
        or args.import_session
        or args.distro
        or args.cpus
        or args.memory
        or args.pids_limit is not None
        or args.model
        or args.device
        or args.podman_arg
        or args.clear_devices
        or args.clear_podman_args
    ):
        raise BoxError(
            f"Unsupported option for '{args.command}'; see 'oc-box {args.command} --help'."
        )
    if args.command == "terminal":
        if args.all or args.delete_sessions or args.yes:
            raise BoxError(
                "Purge options do not apply to terminal; see 'oc-box terminal --help'."
            )
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            raise BoxError(
                "'oc-box terminal' requires an interactive host terminal (TTY); redirected or piped input/output is not accepted."
            )
    if args.device or args.podman_arg or args.clear_devices or args.clear_podman_args:
        if args.command not in ("start", "reset"):
            raise BoxError("Device and Podman options apply only to start/reset.")
        for value in args.device or []:
            validate_device(value)
        for value in args.podman_arg or []:
            validate_podman_arg(value)
    if args.import_session:
        if args.command != "start":
            raise BoxError("--import-session applies only to start.")
        if not valid_session_id(args.import_session):
            raise BoxError("Invalid host session ID.")
    if args.distro:
        args.distro = distro_name(args.distro)
    if args.pids_limit is not None and args.pids_limit < 32:
        raise BoxError("--pids-limit must be at least 32.")
    if args.command == "distros":
        default = host_default()
        for name, (image, _) in DISTROS.items():
            print(
                f"{name:12} {image}" + ("  [host default]" if name == default else "")
            )
        return 0
    if args.command == "list":
        if __package__:
            from .status_report import project_condition
        else:
            from status_report import project_condition

        headers = ("WORKSPACE ID", "DISTRO", "PROJECT", "STATUS", "SESSION ID")
        rows = []
        raw_conditions = []
        for path in workspace_paths():
            data = read_json(path)
            exists, _ = project_condition(data)
            status_label = f"{exists} (standalone)" if is_standalone(data) else exists
            latest = session_state(path).get("last") or "none"
            rows.append(
                (data["id"], data["distro"], data["project"], status_label, latest)
            )
            raw_conditions.append((data["id"], data["project"], exists))
        widths = [
            max(len(row[column]) for row in [headers, *rows])
            for column in range(len(headers))
        ]
        for row in [headers, *rows]:
            print(
                "  ".join(
                    value.ljust(width) for value, width in zip(row, widths)
                ).rstrip()
            )
        for ident, project, condition in raw_conditions:
            if condition in ("identity changed", "marker missing"):
                print(
                    f"oc-box: {ident}: {condition}. Exit/stop its launcher, then use 'oc-box repair --workspace {ident}' to retain its environment and history.",
                    file=sys.stderr,
                )
            elif condition == "marker mismatch":
                print(
                    f"oc-box: {ident}: another workspace owns the marker for {project}. Inspect 'oc-box --status' before stale cleanup with plain 'oc-box purge --workspace {ident}' (no --all or --delete-sessions).",
                    file=sys.stderr,
                )
        return 0
    if args.command != "purge" and (args.all or args.delete_sessions or args.yes):
        raise BoxError("--all, --delete-sessions, and --yes apply only to purge.")
    with contextlib.ExitStack() as routing:
        return _workspace_command(
            args, argv, routing, owning_start_option=owning_start_option
        )


def _workspace_command(args, argv, routing, *, owning_start_option):
    supervised = runtime_safeguard.studio_supervised() is True
    selection = None
    reset_selection = None
    backend_checked = False
    recheck_route = None
    recheck_bulk = None
    invalid_registration = None
    bulk = args.command == "purge" and args.all
    gated = args.command in (
        "start",
        "stop",
        "web",
        "reset",
        "terminal",
        "sync",
        "purge",
        "repair",
    )
    if gated:

        def select():
            if args.command == "repair":
                return find_workspace(
                    args.project, args.workspace, allow_identity_change=True
                )
            return find_workspace(args.project, args.workspace)

        try:
            selection = select()
            path, data = selection
        except _InvalidWorkspaceRegistration as error:
            if bulk:
                # The single-record diagnostic exception cannot certify
                # the whole registry for recursive project removal.
                raise _bulk_purge_refusal() from None
            if args.command == "reset" and args.reset_plan:
                raise
            # Keep the existing backend diagnostic order for an identified
            # malformed legacy row only after proving this exact registry has
            # no managed fence. It is not a candidate for update or launch.
            invalid_registration, path = error, error.path
            recheck_route = routing.enter_context(
                _ordinary_registry_route(
                    path,
                    path.parent.name,
                    args.command,
                    selected=lambda: _same_invalid_registration(path, select),
                )
            )
            if args.command == "web":
                raise
        else:
            if data is not None:
                if bulk:
                    recheck_bulk = routing.enter_context(_bulk_purge_route(path))
                if args.command != "reset":
                    recheck_route = routing.enter_context(
                        _ordinary_workspace_route(path, data, args.command)
                    )
            elif bulk:
                raise BoxError(
                    "No oc-box workspace registered here. Use 'oc-box list' or '--workspace ID'."
                )
    if supervised and (
        args.command != "start"
        or selection is None
        or not selection[1]
        or is_standalone(selection[1])
        or selection[1].get("ready") is not True
        or not web_studio_compat.is_supported_studio_version(
            selection[1].get("opencode_version")
        )
    ):
        raise BoxError(
            "Studio conversion supervision requires an eligible owning start."
        )
    if args.command in ("start", "reset"):
        startup_output.configure(lambda: _startup_logo_choice(args))
    if args.command == "reset":
        # Keep legacy launch diagnostics after the exact registry has been
        # checked for a managed Studio fence.
        if not args.reset_plan and workspace_reset.legacy(args):
            if selection is not None and selection[1] is not None:
                recheck_route = routing.enter_context(
                    _ordinary_workspace_route(*selection, args.command)
                )
            if recheck_route is not None:
                recheck_route()
            reset_feature = (
                "launch-standalone"
                if selection is not None and is_standalone(selection[1])
                else "launch"
            )
            reset_verified_standalone = bool(
                selection is not None
                and selection[1] is not None
                and is_standalone(selection[1])
                and (
                    selection[1].get("verify_runtime") is True
                    or getattr(args, "verify_runtime", None) is True
                )
            )
            with loading_stage("Checking rootless Podman", stage="backend"):
                check_backend(
                    feature=reset_feature,
                    **(
                        {"env": maintenance_host_env(), "local_only": True}
                        if reset_verified_standalone
                        else {}
                    ),
                )
            backend_checked = True
        if invalid_registration is not None:
            recheck_route()
            raise invalid_registration
        reset_selection = selection
        path, data = reset_selection
        if not data:
            raise BoxError(
                "No oc-box workspace registered here. Use 'oc-box list' or '--workspace ID'."
            )
        with _ordinary_workspace_route(
            path, data, args.command, read_only=True
        ) as check_preview:
            request, intent = _reset_request(path, data, args)
            check_preview()
        if args.reset_plan:
            return workspace_reset.preview(request, intent)
        if request.mode == "recreate-required":
            raise BoxError(
                "Changing the distribution, devices or Podman arguments requires 'oc-box reset --recreate'."
            )
        if request.mode == "unchanged":
            print(
                "Requested creation settings already match the registration; no rebuild."
            )
            return 0
        if recheck_route is None:
            recheck_route = routing.enter_context(
                _ordinary_workspace_route(path, data, args.command)
            )
        if request.mode in ("preferences", "policy", "fixed", "opencode-version"):
            recheck_route()
            return _reset_without_launch(path, data, args, request)
        args._reset_request = request
        validate_host_file_open(args, data=data)
        if args.host_drop is True:
            validate_host_drop()
        configure_host_clipboard(args)
    if (
        args.command == "start"
        and not supervised
        and invalid_registration is None
        and os.environ.get("OC_BOX_CONTAINER") != "1"
    ):
        if __package__:
            from .updater import UpdateError, automatic_upgrade
        else:
            from updater import UpdateError, automatic_upgrade

        try:
            automatic_upgrade(APP, launch_args=sys.argv[1:] if argv is None else argv)
        except (UpdateError, OSError, ValueError) as exc:
            startup_output.line(
                f"oc-box: automatic update unavailable: {str(exc).rstrip('.')}; continuing with the installed version.",
                file=sys.stderr,
            )
    web_attach_only = False
    if args.command == "purge" and selection is not None:
        purge_path, selected = selection
        if selected and runtime_safeguard.load(sys.modules[__name__], purge_path):
            # The separately locked route never queries an ambient engine or
            # reuses the ordinary label-wide purge.
            if recheck_route is not None:
                recheck_route()
            if __package__:
                from . import guarded_purge
            else:
                import guarded_purge

            return guarded_purge.purge(
                sys.modules[__name__],
                purge_path,
                selected,
                args,
                before_effects=recheck_route,
            )
    stop_v2 = False
    if args.command == "stop" and selection is not None:
        _, selected = selection
        stop_v2 = bool(
            selected
            and opencode_compat.major(selected.get("opencode_version", "1.0.0")) == 2
        )
    selected_data = selection[1] if selection is not None else None
    if getattr(args, "_create_only", False) and selected_data is not None:
        raise BoxError(
            f"A workspace ({selected_data['id']}) is already registered for {selected_data['project']}. "
            "Use 'oc-box start' to launch it or 'oc-box reset' to change it."
        )
    standalone_selected = is_standalone(selected_data) or bool(
        getattr(args, "_create_standalone", False)
    )
    if standalone_selected:
        if args.command == "sync":
            raise BoxError(
                "Standalone workspaces store conversations inside the container volume and do not sync to host OpenCode. "
                "Use 'oc-box backup' to export this workspace."
            )
        if args.import_session:
            raise BoxError(
                "--import-session reads host OpenCode history and cannot be used on a standalone workspace."
            )
        if any(
            (
                getattr(args, "runtime_guard", False),
                getattr(args, "runtime_slots", False),
                getattr(args, "convert_legacy_container", False),
                getattr(args, "rebuild_legacy_container", False),
            )
        ):
            raise BoxError(
                "Standalone workspaces manage their own in-container OpenCode runtime and cannot use host-binary runtime safeguards."
            )
        if (
            getattr(args, "live_history_sync", None) is not None
            or getattr(args, "live_history_sync_sidebar", None) is not None
        ):
            raise BoxError(
                "Standalone workspaces do not sync session history to the host."
            )
    if args.command == "web":
        _, selected = selection
        web_attach_only = bool(
            selected
            and opencode_compat.major(selected.get("opencode_version", "1.0.0")) == 2
            and workspace_service.controller_running(sys.modules[__name__], selected)
        )
        if not web_attach_only:
            if recheck_route is not None:
                recheck_route()
            args._opencode_release = resolve_workspace_version(
                selected, args, isolated=True
            )
            _validate_web_release(args, args._opencode_release)
    if recheck_route is not None:
        recheck_route()
    if recheck_bulk is not None:
        recheck_bulk()
    if not args.repair_private_home and not stop_v2 and not backend_checked:
        launch_feature = "launch-standalone" if standalone_selected else "launch"
        verified_standalone_selected = bool(
            (
                getattr(args, "standalone", False)
                and getattr(args, "verify_runtime", None) is True
            )
            or (
                selection is not None
                and selection[1] is not None
                and is_standalone(selection[1])
                and selection[1].get("verify_runtime") is True
            )
        )
        with loading_stage("Checking rootless Podman", stage="backend"):
            check_backend(
                **(
                    {"env": maintenance_host_env()}
                    if args.command == "terminal"
                    or getattr(args, "persisted", False)
                    or verified_standalone_selected
                    else {}
                ),
                **({"local_only": True} if verified_standalone_selected else {}),
                **(
                    {"feature": launch_feature}
                    if args.command in ("start", "reset", "sync", "web")
                    else {}
                ),
            )
    if invalid_registration is not None:
        recheck_route()
        raise invalid_registration
    image_preview_snapshot = None
    if not getattr(args, "persisted", False):
        state_root().mkdir(parents=True, exist_ok=True, mode=0o700)
    path, data = (
        selection
        if selection is not None
        else find_workspace(
            args.project, args.workspace, allow_identity_change=args.command == "repair"
        )
    )
    if data is None:
        if owning_start_option:
            raise BoxError(
                "The runtime safeguard can only enroll an existing stopped V2 workspace."
            )
        if args.command not in ("start", "web"):
            raise BoxError(
                "No oc-box workspace registered here. Use 'oc-box list' or '--workspace ID'."
            )
        if args.resume:
            raise BoxError("No workspace/session exists here to resume.")
        project = validate_project(args.project)
        creating_standalone = bool(getattr(args, "_create_standalone", False))
        version = getattr(args, "_opencode_release", None)
        if version is None:
            if creating_standalone:
                requested_version = getattr(args, "opencode_version", None)
                if requested_version is not None:
                    version = validate_standalone_version(requested_version)
                else:
                    with loading_stage(
                        "Resolving latest OpenCode release", stage="version"
                    ):
                        version = resolve_standalone_opencode_version()
            else:
                with loading_stage("Checking OpenCode version", stage="version"):
                    version = detect_opencode_release(isolated=args.command == "web")
        if args.command == "web":
            _validate_web_release(args, version)
        if args.no_vault and opencode_compat.major(version) != 2:
            raise BoxError("--no-vault requires native OpenCode 2.x.")
        if args.live_history_sync is not None and opencode_compat.major(version) != 2:
            raise BoxError(
                "--live-history-sync/--no-live-history-sync require native OpenCode 2.x."
            )
        if (
            args.live_history_sync_sidebar is not None
            and opencode_compat.major(version) != 2
        ):
            raise BoxError(
                "--live-history-sync-sidebar/--no-live-history-sync-sidebar require native OpenCode 2.x."
            )
        if (
            getattr(args, "features_sidebar", None) is not None
            and opencode_compat.major(version) != 2
        ):
            raise BoxError(
                "--features-sidebar/--no-features-sidebar require native OpenCode 2.x."
            )
        if args.image_preview:
            if opencode_compat.major(version) != 2:
                raise BoxError("--image-preview requires native OpenCode 2.x.")
            if not creating_standalone:
                image_preview_snapshot = validate_image_preview(version)
        validate_host_file_open(args, version)
        if args.host_drop is True:
            validate_host_drop(version)
        configure_host_clipboard(args, version)
        if opencode_compat.major(version) == 2:
            check_private_output()
        chosen_distro = distro_name(args.distro or host_default())
        if getattr(args, "runtime_slots", False):
            if chosen_distro == "alpine":
                raise BoxError("--runtime-slots does not support Alpine.")
            if (
                opencode_compat.major(version) != 2
                or runtime_safeguard.release_key(version) is None
            ):
                raise BoxError(
                    "--runtime-slots requires a stable native OpenCode 2.x release."
                )
            runtime_safeguard.entrypoint_migration.engine_environment(
                sys.modules[__name__]
            )
            runtime_safeguard.check_slot_engine(sys.modules[__name__])
        args._opencode_release = version
        if getattr(args, "runtime_slots", False):

            def _slot_extra(ident):
                updates = {
                    "slot_volume": runtime_slot.slot_volume_name(ident),
                    "opencode_version": version,
                    "ready": False,
                }
                for name in ("cpus", "memory"):
                    if getattr(args, name):
                        updates[name] = getattr(args, name)
                if args.pids_limit is not None:
                    updates["pids"] = args.pids_limit
                return updates

            path, data = create_workspace(project, chosen_distro, extra=_slot_extra)
        elif creating_standalone:
            if (
                getattr(args, "verify_runtime", None) is True
                and opencode_compat.major(version) != 2
            ):
                raise BoxError("--verify-runtime requires native OpenCode 2.x.")
            path, data = create_workspace(
                project,
                chosen_distro,
                extra={
                    "standalone": True,
                    "opencode_version": version,
                    "credentials": {"mode": "none", "env": [], "vault": []},
                    **(
                        {"verify_runtime": True}
                        if getattr(args, "verify_runtime", None) is True
                        else {}
                    ),
                },
            )
        else:
            path, data = create_workspace(project, chosen_distro)
    if gated and recheck_route is None:
        # A fresh registration still needs the same gate before launch.
        # Do not rescan and switch to another workspace after preflight.
        recheck_route = routing.enter_context(
            _ordinary_workspace_route(path, data, args.command)
        )
    if recheck_route is not None:
        recheck_route()
    if data.get("version") != 2:
        raise BoxError(
            "This workspace uses the retired experimental tool-routing design. Purge it with the older launcher before creating a new environment."
        )
    lifecycle_output.bind_workspace(data.get("id"))
    if args.command in (
        "start",
        "sync",
        "web",
        "terminal",
    ) and workspace_reset.pending(sys.modules[__name__], path, data):
        raise BoxError(workspace_reset.PENDING_MESSAGE)
    # Explicit stop is usable from a second terminal. Tool calls
    # never auto-restart a stopped container; the running TUI can then be exited.
    if args.command == "stop":
        if opencode_compat.major(data.get("opencode_version", "1.0.0")) == 1:
            recheck_route()
            _stop_selected(path, data)
        else:
            _stop_v2(path, data, before_effects=recheck_route)
        print("Container stopped; files, packages, and conversations retained.")
        return 0
    if (
        (
            args.command in ("start", "terminal", "web")
            or (reset_selection is not None and args._reset_request.mode == "client")
        )
        and opencode_compat.major(data.get("opencode_version", "1.0.0")) == 2
        and not runtime_safeguard.entrypoint_migration.in_progress(data)
    ):
        if args.command == "terminal" and not args.maintenance:
            recheck_route()
            with workspace_service.attach(
                sys.modules[__name__], path, data
            ) as connection:
                selected_session = workspace_service.require_session(
                    sys.modules[__name__], connection
                )
                command = workspace_service.client_command(
                    sys.modules[__name__],
                    data,
                    connection,
                    [
                        *runtime_safeguard.SYSTEM_HELPER,
                        "-c",
                        (PACKAGE / "session_terminal.py").read_text(),
                        connection["url"],
                        selected_session,
                        container_project(data),
                    ],
                    interactive=True,
                )
                print(
                    "oc-box: Attaching terminal client to session "
                    + selected_session
                    + "; the existing service and credentials are retained.",
                    flush=True,
                )
                print(
                    "oc-box: Session shell terminal; Ctrl-] detaches and keeps it running, 'exit' closes the shell.",
                    flush=True,
                )
                if __package__:
                    from .terminal_ui import run_tui as relay
                else:
                    from terminal_ui import run_tui as relay
                return relay(
                    command,
                    env=command.environment,
                    show_loading=False,
                    **getattr(command, "engine_spawn_options", {}),
                )
        if args.command in ("start", "reset") and workspace_service.controller_running(
            sys.modules[__name__], data
        ):
            if supervised:
                raise BoxError(
                    "Studio conversion supervision requires an eligible owning start."
                )
            recheck_route()
            if any(
                (
                    args.new,
                    args.import_session,
                    args.model,
                    args.distro if reset_selection is None else None,
                    args.cpus,
                    args.memory,
                    args.pids_limit is not None,
                    args.device if reset_selection is None else None,
                    args.podman_arg if reset_selection is None else None,
                    args.clear_devices if reset_selection is None else False,
                    args.clear_podman_args if reset_selection is None else False,
                    args.no_vault,
                    args.image_preview is not None,
                    args.live_history_sync is not None,
                    args.live_history_sync_sidebar is not None,
                    getattr(args, "features_sidebar", None) is not None,
                    getattr(args, "runtime_guard", False),
                    getattr(args, "runtime_slots", False),
                    getattr(args, "convert_legacy_container", False),
                    getattr(args, "rebuild_legacy_container", False),
                )
            ):
                raise BoxError(
                    "An active V2 workspace accepts additional TUI clients with selectors/--resume only; change session/configuration after the owner exits."
                )
            validate_host_file_open(args, data.get("opencode_version"), data)
            saved = workspace_ui_preferences(path, data)
            defer = {"persist": False} if reset_selection is not None else {}
            configure_host_drop(
                path, data, args, data.get("opencode_version"), saved=saved, **defer
            )
            configure_host_clipboard_preferences(
                path, data, args, data.get("opencode_version"), **defer
            )
            configure_host_clipboard(args, data.get("opencode_version"))
            with workspace_service.attach(
                sys.modules[__name__], path, data
            ) as connection:
                if reset_selection is not None:
                    workspace_reset.save_preferences(
                        sys.modules[__name__], path, data, args._reset_request
                    )
                if saved.get("addons", {}).get("activity-timeline", False):
                    startup_output.line(
                        "oc-box: Activity timeline is available only on the owning TUI launch.",
                        flush=True,
                    )
                if saved.get("addons", {}).get("inline-timestamps", False):
                    startup_output.line(
                        "oc-box: Inline timestamps are available only on the owning TUI launch.",
                        flush=True,
                    )
                if (
                    saved.get("image_preview") is True
                    and connection.get("image_preview", False) is False
                ):
                    startup_output.line(
                        "oc-box: Image preview override is off for the running owner. "
                        "The saved preference applies on the next owning launch.",
                        flush=True,
                    )
                features_sidebar_payload = _client_features_sidebar_payload(
                    args,
                    data,
                    connection,
                    saved=saved,
                    ui_owner=False,
                )
                command = workspace_service.client_command(
                    sys.modules[__name__],
                    data,
                    connection,
                    [
                        CONTAINER_OPENCODE,
                        container_project(data),
                        "--server",
                        connection["url"],
                        *(
                            ["--session", connection["session"]]
                            if connection["session"] is not None
                            else []
                        ),
                    ],
                    interactive=True,
                    file_preview=effective_host_file_open(args, data),
                    **(
                        {"features_sidebar": features_sidebar_payload}
                        if features_sidebar_payload is not None
                        else {}
                    ),
                )
                return run_native_tui(
                    data,
                    command,
                    connection,
                    host_drop_enabled=effective_host_drop(args),
                    host_drop_required=args.host_drop is True,
                    **(
                        {
                            "host_clipboard_reader": args._host_clipboard_reader,
                            "host_clipboard_symlinks": effective_host_clipboard_symlinks(
                                args
                            ),
                        }
                        if effective_host_clipboard(args)
                        else {}
                    ),
                )
        if args.command == "web" and web_attach_only:
            # A request that observed an existing controller is attach-only.
            # Losing it before the actual attach must not turn this request
            # into an owner launch, native probe or vault unlock.
            recheck_route()
            if args.no_vault:
                raise BoxError(
                    "An attached web client cannot change vault use; exit the owning launcher before a --no-vault launch."
                )
            if (
                args.live_history_sync is not None
                or args.live_history_sync_sidebar is not None
            ):
                raise BoxError(
                    "An attached web client cannot change live history sync; exit the owning launcher before using --live-history-sync/--no-live-history-sync or sidebar options."
                )
            with workspace_service.attach(
                sys.modules[__name__], path, data
            ) as connection:
                _validate_web_release(args, connection["version"])
                with workspace_service.studio_launch_context(
                    path=path,
                    owning=False,
                    control_socket=workspace_service.current_attach_stream(),
                ):
                    return workspace_service.web_session(
                        sys.modules[__name__], data, connection, args
                    )
    if recheck_route is not None:
        recheck_route()
    with workspace_lock(path), contextlib.ExitStack() as launch_context:
        if recheck_route is not None:
            recheck_route()
        elif args.command != "repair":
            rechecked_path, data = find_workspace(None, data["id"])
            if rechecked_path != path or not data or data.get("version") != 2:
                raise BoxError(
                    "The workspace registration changed; retry with the intended workspace."
                )
        if args.command == "purge":

            def before_purge():
                recheck_route()
                if recheck_bulk is not None:
                    recheck_bulk()

            before_purge()
            return _locked_workspace_command(
                path,
                data,
                args,
                launch_context,
                image_preview_snapshot,
                before_purge=before_purge,
            )
        result = _locked_workspace_command(
            path, data, args, launch_context, image_preview_snapshot
        )
    pending_backup = getattr(args, "_pending_owned_backup", None)
    if pending_backup is not None and result == 0:
        if __package__:
            from . import backups
        else:
            import backups
        backup_args = argparse.Namespace(
            project=None,
            workspace=pending_backup.workspace_id,
            output=pending_backup.output,
            portable=pending_backup.portable,
            recipient=[],
            host=False,
            opencode_auth_export=None,
            min_passphrase_length=None,
        )
        try:
            backups.make_backup(sys.modules[__name__], backup_args)
        except backups.BackupError as exc:
            raise BoxError(str(exc)) from exc
    return result


def _locked_workspace_command(
    path, data, args, launch_context, image_preview_snapshot, *, before_purge=None
):
    if data.get("restore_incomplete") and args.command != "purge":
        raise BoxError(
            "This workspace restore did not finish. Do not start it; inspect backup recovery staging and use plain purge by ID before retrying into a new destination."
        )
    migration = runtime_safeguard.entrypoint_migration
    if migration.graceful_pending(data) is True:
        raise BoxError(migration.GRACEFUL_PENDING)
    pending = migration.FIELD in data
    explicit = getattr(args, "convert_legacy_container", False) or getattr(
        args, "rebuild_legacy_container", False
    )
    if pending and (args.command != "start" or not explicit):
        raise BoxError(migration.PENDING)
    if migration.RETIRE in data:
        migration.retirement_target(sys.modules[__name__], data)
        if args.command != "start":
            raise BoxError(migration.RETIRE_PENDING)
    record = (
        runtime_safeguard.load(sys.modules[__name__], path)
        if args.command in ("start", "sync", "web", "terminal", "purge")
        else None
    )
    reset = None
    if args.command == "reset":
        reset, _ = _reset_request(path, data, args)
        if reset != getattr(args, "_reset_request", reset):
            raise BoxError(
                "The reset plan changed during selection; retry after reviewing 'oc-box reset --plan'."
            )
    elif args.command in (
        "start",
        "sync",
        "web",
        "terminal",
        "purge",
    ) and workspace_reset.pending(sys.modules[__name__], path, data):
        raise BoxError(workspace_reset.PENDING_MESSAGE)
    if is_standalone(data):
        if args.command == "sync":
            raise BoxError(
                "Standalone workspaces store conversations inside the container volume and do not sync to host OpenCode. "
                "Use 'oc-box backup' to export this workspace."
            )
        if data.get("slot_volume"):
            raise BoxError("Standalone workspaces cannot use host digest-slot volumes.")
    if args.command == "sync" and getattr(args, "persisted", False):
        if migration.RECEIPT in data and record is None:
            raise BoxError(
                "The replacement container has not completed guarded runtime enrollment. "
                "Persisted history did not start it."
            )
        if record is not None:
            launch_context.enter_context(
                runtime_safeguard.admit(
                    sys.modules[__name__],
                    path,
                    data,
                    args,
                    record,
                    engine_env=maintenance_host_env(),
                )
            )
        version = getattr(args, "_opencode_release", None) or detect_opencode_release(
            isolated=True
        )
        return _launch_persisted_sync(path, data, version)
    if getattr(args, "runtime_slots", False) and not data.get("slot_volume"):
        raise BoxError(
            "--runtime-slots cannot be enabled on an existing standard workspace; "
            "create a new workspace with --runtime-slots instead."
        )
    created_slot_container = False
    if (
        args.command == "start"
        and data.get("slot_volume")
        and record is None
        and data.get("ready") is False
    ):
        try:
            expected_slot = runtime_slot.slot_volume_name(data.get("id"))
        except runtime_slot.SlotError:
            raise BoxError("Invalid workspace ID for runtime slot volume.") from None
        if data.get("slot_volume") != expected_slot:
            raise BoxError("Runtime slot volume does not match the workspace ID.")
        if data.get("distro") == "alpine":
            raise BoxError("--runtime-slots does not support Alpine.")
        if args.distro and distro_name(args.distro) != data["distro"]:
            raise BoxError(
                f"Existing digest-slot workspace uses {data['distro']}; "
                "changing the distribution is unavailable on a digest-slot workspace."
            )
        if getattr(args, "import_session", None):
            raise BoxError("--runtime-slots cannot be used with --import-session.")
        if getattr(args, "convert_legacy_container", False) or getattr(
            args, "rebuild_legacy_container", False
        ):
            raise BoxError(
                "--runtime-slots cannot be combined with legacy container conversion or rebuild."
            )
        if data.get("devices") or args.device or args.clear_devices:
            raise BoxError(
                "--runtime-slots cannot be used with custom device mappings."
            )
        if data.get("podman_args") or args.podman_arg or args.clear_podman_args:
            raise BoxError(
                "--runtime-slots cannot be used with custom Podman arguments."
            )
        engine_env = migration.engine_environment(sys.modules[__name__])
        if inspect_owned(data, local_only=True, env=engine_env) is None:
            live_version = (
                getattr(args, "_opencode_release", None) or detect_opencode_release()
            )
            if (
                opencode_compat.major(live_version) != 2
                or runtime_safeguard.release_key(live_version) is None
            ):
                raise BoxError(
                    "--runtime-slots requires a stable native OpenCode 2.x release."
                )
            recorded_version = data.get("opencode_version")
            if recorded_version is not None:
                recorded_key = runtime_safeguard.release_key(recorded_version)
                if recorded_key is None or (
                    runtime_safeguard.release_key(live_version) < recorded_key
                ):
                    raise BoxError(
                        "The host OpenCode release is below or outside this digest-slot "
                        "workspace's recorded OpenCode 2.x baseline."
                    )
            if args.pids_limit is not None and args.pids_limit < 32:
                raise BoxError("--pids-limit must be at least 32.")
            runtime_safeguard.check_slot_engine(sys.modules[__name__])
            args._opencode_release = live_version
            if recorded_version is None:
                data["opencode_version"] = live_version
            for name in ("cpus", "memory"):
                if getattr(args, name):
                    data[name] = getattr(args, name)
            if args.pids_limit is not None:
                data["pids"] = args.pids_limit
            create_container(
                path,
                data,
                environment=engine_env,
                slot_volume=expected_slot,
            )
            created_slot_container = True
    pre_enrollment_slot_purge = (
        args.command == "purge"
        and record is None
        and bool(data.get("slot_volume"))
        and data.get("ready") is False
    )
    guard = (
        record is not None
        or (bool(data.get("slot_volume")) and not pre_enrollment_slot_purge)
        or getattr(args, "runtime_slots", False)
        or migration.RETIRE in data
        or getattr(args, "runtime_guard", False)
        or explicit
        or (
            migration.RECEIPT in data
            and args.command in ("start", "reset", "sync", "web", "terminal", "purge")
        )
    )
    studio_options = {}
    if (
        not guard
        and not is_standalone(data)
        and args.command == "start"
        and data.get("ready") is True
        and studio_installed()
        and web_studio_compat.is_supported_studio_version(data.get("opencode_version"))
    ):
        if __package__:
            from . import studio_init_offer
        else:
            import studio_init_offer

        review = launch_context.enter_context(
            studio_init_offer.owning_review(sys.modules[__name__], path, data, args)
        )
        if review is not None:
            studio_review, studio_engine = review
            studio_options = {
                "studio_review": studio_review,
                "engine_env": studio_engine,
            }
            guard = True
    if runtime_safeguard.studio_supervised() is True and not studio_options:
        raise BoxError("Studio conversion supervision requires an accepted review.")
    credentials_open = False

    def open_credentials():
        nonlocal credentials_open
        try:
            launch_context.enter_context(launch_credentials(data, args))
        except vault.VaultError as exc:
            raise BoxError(str(exc)) from exc
        credentials_open = True

    if guard:
        if args.command == "purge":
            raise BoxError(_GUARDED_PURGE_RESELECT)
        launch_context.enter_context(
            runtime_safeguard.admit(
                sys.modules[__name__],
                path,
                data,
                args,
                record,
                prepare_replacement=open_credentials,
                **studio_options,
            )
        )
    if (
        is_standalone(data)
        and reset is not None
        and reset.mode == "recreate"
        and "opencode_version" in reset.settings
    ):
        args._opencode_release = validate_standalone_version(
            reset.settings["opencode_version"]
        )
    if args.command == "web":
        args._opencode_release = resolve_workspace_version(data, args, isolated=True)
        _validate_web_release(args, args._opencode_release)
    if (
        args.image_preview
        or getattr(args, "host_file_open", None) is True
        or args.host_drop is True
        or effective_host_clipboard(args)
        or getattr(args, "live_history_sync", None) is not None
        or getattr(args, "live_history_sync_sidebar", None) is not None
        or getattr(args, "features_sidebar", None) is not None
    ):
        version = resolve_workspace_version(data, args)
        if args.image_preview:
            if opencode_compat.major(version) != 2:
                raise BoxError("--image-preview requires native OpenCode 2.x.")
            if image_preview_snapshot is None and not is_standalone(data):
                image_preview_snapshot = validate_image_preview(version)
        if (
            getattr(args, "live_history_sync", None) is not None
            and opencode_compat.major(version) != 2
        ):
            raise BoxError(
                "--live-history-sync/--no-live-history-sync require native OpenCode 2.x."
            )
        if (
            getattr(args, "live_history_sync_sidebar", None) is not None
            and opencode_compat.major(version) != 2
        ):
            raise BoxError(
                "--live-history-sync-sidebar/--no-live-history-sync-sidebar require native OpenCode 2.x."
            )
        if (
            getattr(args, "features_sidebar", None) is not None
            and opencode_compat.major(version) != 2
        ):
            raise BoxError(
                "--features-sidebar/--no-features-sidebar require native OpenCode 2.x."
            )
        validate_host_file_open(args, version, data)
        args._opencode_release = version
        configure_host_clipboard(args, version)
    if args.command in ("start", "reset"):
        saved = workspace_ui_preferences(path, data)
        args._activity_timeline = saved.get("addons", {}).get(
            "activity-timeline", False
        )
        args._inline_timestamps = saved.get("addons", {}).get(
            "inline-timestamps", False
        )
        if args.image_preview is None and saved.get("image_preview") is True:
            # Saved policy applies only to a new owner. V1 keeps ordinary
            # behavior with a notice; invalid V2 CLI settings fail before any preference
            # writes, credential unlock or reset.
            version = getattr(args, "_opencode_release", None)
            if version is None:
                with loading_stage("Checking OpenCode version", stage="version"):
                    version = resolve_workspace_version(data, args)
                args._opencode_release = version
            if opencode_compat.major(version) == 2:
                if not is_standalone(data):
                    image_preview_snapshot = validate_image_preview(version)
                args._image_preview_enabled = True
            else:
                startup_output.line(
                    "oc-box: Image preview override is off: native OpenCode 2.x "
                    "is required. The saved preference is unchanged.",
                    flush=True,
                )
        defer = {"persist": False} if reset is not None else {}
        configure_host_drop(
            path,
            data,
            args,
            getattr(args, "_opencode_release", None),
            saved=saved,
            **defer,
        )
        configure_host_clipboard_preferences(
            path, data, args, getattr(args, "_opencode_release", None), **defer
        )
        configure_live_history_sync(
            path,
            data,
            args,
            getattr(args, "_opencode_release", None),
            saved=saved,
            **defer,
        )
        configure_features_sidebar(
            path,
            data,
            args,
            getattr(args, "_opencode_release", None),
            saved=saved,
            **defer,
        )
    elif args.command == "web":
        configure_live_history_sync(
            path,
            data,
            args,
            args._opencode_release,
        )
    if reset is not None and reset.mode == "client":
        if args.no_vault:
            version = resolve_workspace_version(data, args)
            args._opencode_release = version
            if opencode_compat.major(version) != 2:
                raise BoxError("--no-vault requires native OpenCode 2.x.")
        info = inspect_owned(data)
        if info is None:
            raise BoxError(_RESET_CONTAINER_MISSING)
        ident = info.get("Id")
        if type(ident) is not str or not re.fullmatch(r"[0-9a-f]{64}", ident):
            raise BoxError(
                "Could not verify the existing workspace container for reset."
            )
        token = _RESET_CONTAINER.set((data["container"], ident))
        launch_context.callback(_RESET_CONTAINER.reset, token)
    if args.command in ("start", "reset", "web") and not credentials_open:
        # Validate/unlock before setup or reset changes the environment.
        # Wrong/missing credentials must never destroy the old OS.
        open_credentials()
    if args.command in ("start", "reset", "sync", "terminal", "web"):
        refresh_workspace_identity(path, data)
    if args.command == "terminal":
        return maintenance_terminal(path, data)
    if args.command == "repair":
        if args.repair_private_home:
            return runtime_safeguard.repair_private_home(
                sys.modules[__name__], path, data
            )
        repair_workspace(path, data)
        return 0
    if args.command in ("start", "reset", "sync", "web"):
        if (
            args.command == "start"
            and args.distro
            and distro_name(args.distro) != data["distro"]
        ):
            if data.get("slot_volume"):
                raise BoxError(
                    f"Existing digest-slot workspace uses {data['distro']}; "
                    "changing the distribution is unavailable on a digest-slot workspace."
                )
            raise BoxError(
                f"Existing workspace uses {data['distro']}. Use 'oc-box reset --recreate --distro {args.distro}' to switch."
            )
        if reset is None:
            configure_podman_options(data, args)
        elif reset.mode == "recreate":
            # Identity and credential validation take precedence; validate
            # CLI compatibility before deleting a working container.
            if is_standalone(data):
                target_release = reset.settings.get(
                    "opencode_version", data.get("opencode_version")
                )
                args._opencode_release = validate_standalone_version(target_release)
            else:
                if (
                    getattr(args, "_opencode_release", None) is not None
                    and detect_opencode_release() != args._opencode_release
                ):
                    raise BoxError(
                        "The host OpenCode release changed during credential preparation; reset was not performed. Retry with the intended executable."
                    )
                if getattr(args, "_opencode_release", None) is None:
                    args._opencode_release = detect_opencode_release()
            if (
                opencode_compat.major(args._opencode_release) == 2
                or credentials.has_unlocked_values()
            ):
                check_private_output()
            desired = workspace_reset.settings_for_recreation(data, reset, DISTROS)
            check_resource_controllers(desired)
            workspace_reset.save_preferences(sys.modules[__name__], path, data, reset)
            if (
                args.live_history_sync is not None
                or args.live_history_sync_sidebar is not None
            ):
                _persist_live_history_sync(
                    path,
                    data,
                    live_history_sync=args.live_history_sync,
                    live_history_sync_sidebar=args.live_history_sync_sidebar,
                )
            if getattr(args, "features_sidebar", None) is not None:
                _persist_features_sidebar(path, data, args.features_sidebar)
            remove_resources(data, keep_home=True)
            data = desired
            atomic_json(path, data)
        elif reset.mode == "client":
            workspace_reset.save_preferences(sys.modules[__name__], path, data, reset)
            if (
                args.live_history_sync is not None
                or args.live_history_sync_sidebar is not None
            ):
                _persist_live_history_sync(
                    path,
                    data,
                    live_history_sync=args.live_history_sync,
                    live_history_sync_sidebar=args.live_history_sync_sidebar,
                )
            if getattr(args, "features_sidebar", None) is not None:
                _persist_features_sidebar(path, data, args.features_sidebar)
        else:
            raise BoxError(
                "Reset action changed before launch; retry 'oc-box reset --plan'."
            )
        if reset is None:
            for name in ("cpus", "memory"):
                if getattr(args, name):
                    if not created_slot_container and inspect_owned(data):
                        raise BoxError("Change resource limits using 'oc-box reset'.")
                    data[name] = getattr(args, name)
            if args.pids_limit is not None:
                if args.pids_limit < 32:
                    raise BoxError("--pids-limit must be at least 32.")
                if not created_slot_container and inspect_owned(data):
                    raise BoxError("Change resource limits using 'oc-box reset'.")
                data["pids"] = args.pids_limit
            atomic_json(path, data)
        return launch(
            path,
            data,
            args,
            **(
                {"image_preview_snapshot": image_preview_snapshot}
                if effective_image_preview(args)
                else {}
            ),
        )
    if args.command == "purge":
        if before_purge is None:
            purge(path, data, args)
        else:
            purge(path, data, args, before_effects=before_purge)
    return 0


def _help_requested(arguments):
    """Keep help and help-like syntax out of the activity journal."""
    for argument in arguments:
        if argument == "--":
            break
        flag = argument.partition("=")[0]
        if flag.startswith("--"):
            if "--help".startswith(flag):
                return True
        elif "h" in argument and re.fullmatch(r"-(?:[hy]+|[hy]=[hy]*)", argument):
            # Only -h and -y are launcher short switches. Older argparse also
            # treats -y=h as -y -h. Leave validity to the parser, and do not
            # mistake a value such as '-draft checkout' for a flag cluster.
            return True
    return False


def entrypoint():
    arguments = sys.argv[1:]
    if arguments and arguments[0] == "--uninstall":
        # Uninstall never resolves a workspace or touches the activity journal.
        return main(arguments)
    informational = _help_requested(arguments) or any(
        arg in arguments for arg in ("--version", "--about", "--status", "--demo")
    )
    command = (
        arguments[0] if arguments and not arguments[0].startswith("-") else "start"
    )
    launch_options = None
    try:
        if command == "web":
            launch_options = workspace_service.parse_web_args(arguments[1:])
            launch_options.command = command
        elif command in _LOGGING_COMMANDS:
            # A selector-first command may be read-only. Use the actual parser
            # before any journal append; only valid options can select a sink.
            launch_options = parser().parse_args(arguments)
            command = launch_options.command
            if command == "web":
                raise BoxError(_WEB_ORDER_ERROR)
        elif (
            command != "logs"
            and not informational
            and _has_launcher_logging_flag(arguments[1:])
        ):
            raise BoxError(_LOGGING_SCOPE_ERROR)
        elif command in _JOURNALED_COMMANDS and command != "tui" and not informational:
            for argument in arguments[1:]:
                if argument == "--":
                    break
                flag = argument.partition("=")[0]
                if flag.startswith("--ta") and "--table".startswith(flag):
                    raise BoxError(_STATUS_TABLE_ERROR)
        if (
            launch_options is None
            and command in _JOURNALED_COMMANDS
            and not informational
        ):
            for argument in arguments[1:]:
                if argument == "--":
                    break
                flag = argument.partition("=")[0]
                if flag.startswith("--rep") and "--repair-interrupted".startswith(flag):
                    raise BoxError(
                        "--repair-interrupted applies only to sync with optional workspace selectors."
                    )
        if command == "tui" and not informational:
            if __package__:
                from .tui import parser as dashboard_parser
            else:
                from tui import parser as dashboard_parser
            # Use argparse's actual mode, including --dem, before opening the
            # activity journal. The dashboard parser uses only the stdlib.
            informational = dashboard_parser().parse_args(arguments[1:]).demo
        if launch_options is not None:
            _validate_reset_options(launch_options)
            _validate_logging_options(launch_options)
            _validate_table_options(launch_options)
            if getattr(launch_options, "repair_interrupted", False):
                _validate_interrupted_repair_options(launch_options)
                informational = True
            # Argparse accepts abbreviations such as --statu. The parsed
            # request, not the spelling in argv, determines read-only behavior.
            informational = informational or _informational_request(launch_options)
    except BoxError as exc:
        print(f"oc-box: {exc}", file=sys.stderr)
        return 1
    journaled = command in _JOURNALED_COMMANDS and not informational
    started = time.monotonic()

    def journal(event, code=None):
        if not journaled:
            return
        try:
            fields = dict(
                command=lifecycle_output.command_name()
                or _journal_command_name(command),
                workspace=lifecycle_output.workspace(),
                exit_code=code,
                duration_ms=int((time.monotonic() - started) * 1000),
            )
            lifecycle_output.console_event(event, **fields)
            if event != "command.started":
                lifecycle_output.flush()
            if __package__:
                from .activity_log import record_event
            else:
                from activity_log import record_event
            record_event(event, **fields)
        except Exception:
            # Diagnostics must never alter lifecycle results or expose private
            # errors. No argv/env/native output is sent to the journal.
            pass
        except KeyboardInterrupt:
            if event == "command.started":
                raise

    reporting = (
        lifecycle_output.invocation(
            _journal_command_name(command),
            verbose=launch_options.lifecycle_diagnostics,
            console_level=launch_options.verbose,
            capture_preparation=launch_options.capture_preparation,
        )
        if journaled and command in _LOGGING_COMMANDS
        else contextlib.nullcontext()
    )
    policy = (
        log_config.overrides(
            directory=launch_options.log_dir, journald=launch_options.journald
        )
        if launch_options is not None and command in _LOGGING_COMMANDS
        else contextlib.nullcontext()
    )
    with policy, startup_output.invocation(), reporting:
        try:
            journal("command.started")
            result = main()
        except (BoxError, vault.VaultError, OSError, ValueError) as exc:
            if not getattr(exc, "history_outcome_reported", False):
                startup_output.line(f"oc-box: {exc}", file=sys.stderr)
            result = 1
        except KeyboardInterrupt:
            result = 130
        except SystemExit as exc:
            code = exc.code if type(exc.code) is int else 1
            journal("command.finished" if code == 0 else "command.failed", code)
            raise
        except BaseException as exc:
            journal("command.failed", 1)
            if getattr(exc, "history_outcome_reported", False):
                return 1
            raise
        journal("command.finished" if not result else "command.failed", result or 0)
        return result


def _installed_entrypoint():
    if (
        __package__
        or PACKAGE.parent.name != "releases"
        or _help_requested(sys.argv[1:])
    ):
        return entrypoint()
    from install_ownership import installed_runtime_use, OwnershipError

    try:
        with installed_runtime_use(PACKAGE):
            return entrypoint()
    except OwnershipError as exc:
        print(f"oc-box: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(_installed_entrypoint())

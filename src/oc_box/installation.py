"""Stage complete user-local installations and atomically switch the launcher."""

import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import venv

if __package__:
    from .paths import runtime_root, source_root
    from .version_info import get_version_info
else:
    from paths import runtime_root, source_root
    from version_info import get_version_info

CORE_RUNTIME_FILES = (
    "oc_box.py",
    "dependencies.py",
    "host_environment.py",
    "private_memory.py",
    "opencode_compat.py",
    "opencode_v2_io.py",
    "native_preflight.py",
    "native_runtime_guard.py",
    "runtime_safeguard.py",
    "runtime_slot.py",
    "entrypoint_migration.py",
    "studio_approval.py",
    "guarded_discard.py",
    "guarded_purge.py",
    "purge_projection.py",
    "podman_config_layers.py",
    "stale_cleanup.py",
    "guarded_devices.py",
    "workspace_service.py",
    "web_ssl.py",
    "web_studio_guest_durable_fence.py",
    "web_studio_guest_native_control.py",
    "web_studio_guest_native_retirement.py",
    "web_studio_guest_native_startup.py",
    "web_studio_compat.py",
    "web_studio_guest_owner.py",
    "web_studio_guest_resident_supervisor.py",
    "web_named_stop_fence.py",
    "studio_registry.py",
    "web_tls.py",
    "web_local_origins.py",
    "web_handoff.py",
    "web_native_pair.py",
    "web_named_native_profile.py",
    "web_named_local.py",
    "web_named_headers.py",
    "web_named_account_assets.py",
    "web_named_bootstrap.py",
    "web_named_handoff.py",
    "web_named_listeners.py",
    "web_named_owner.py",
    "web_named_protocol.py",
    "web_named_relay.py",
    "web_named_transport.py",
    "web_bootstrap.py",
    "web_account_ingress.py",
    "web_app_ingress.py",
    "web_accounts.py",
    "web_admission.py",
    "web_pake_flow.py",
    "web_pake_worker.py",
    "oc-box-mark.png",
    "workspace_control.py",
    "process_identity.py",
    "history_overlap_domains.py",
    "history_overlap_engine.py",
    "history_overlap_engine_config.py",
    "history_overlap_io.py",
    "history_overlap_order.py",
    "history_overlap_remote.py",
    "history_overlap_writer.py",
    "host_archive_service.py",
    "live_history_sync.py",
    "live_history_worker.py",
    "history_activity_wait.py",
    "history_reader.py",
    "history_recovery.py",
    "history_sync_cache.py",
    "history_sync_engine.py",
    "history_sync_policy.py",
    "history_sync_reporting.py",
    "history_write_intent.py",
    "interrupted_repair.py",
    "interrupted_repair_jobs.py",
    "interrupted_repair_observer.py",
    "interrupted_repair_probe.py",
    "native_tabs.py",
    "ui_state.py",
    "ui_state_server.js",
    "ui_state_tui.js",
    "ui_state_rpc.js",
    "ui_state_memory.js",
    "resource_fix.py",
    "resource_monitor.py",
    "resource_monitor_guest.py",
    "resource_observer.py",
    "resource_sampler.py",
    "resource_limit_apply.py",
    "resource_pressure_tui.js",
    "history_sync_tui.tsx",
    "history_sync_status.mjs",
    "features_sidebar_tui.tsx",
    "features_sidebar_state.mjs",
    "file_preview.py",
    "file_preview_io.py",
    "file_preview_tui.tsx",
    "activity_timeline_tui.tsx",
    "activity_timeline_events.mjs",
    "inline_timestamps.mjs",
    "inline_timestamps_tui.mjs",
    "file_preview_png.py",
    "file_preview_host.py",
    "file_open_formats.py",
    "host_file_open_policy.py",
    "session_terminal.py",
    "sharing.py",
    "attachments.py",
    "attachment_io.py",
    "host_drop.py",
    "host_clipboard.py",
    "host_drop_io.py",
    "host_drop_input.py",
    "workspace_preferences.py",
    "workspace_reset.py",
    "plugin_compat.py",
    "plugin_bridge.js",
    "backups.py",
    "backup_crypto.py",
    "host_backup_payload.py",
    "host_backup_restore.py",
    "host_backup_auth.py",
    "backup_archive.py",
    "vault.py",
    "secret_prompt.py",
    "credentials.py",
    "__init__.py",
    "__main__.py",
    "bootstrap.py",
    "sync_config.py",
    "startup_output.py",
    "terminal_ui.py",
    "cli_help.py",
    "cli_table.py",
    "status_report.py",
    "activity_log.py",
    "journal_output.py",
    "lifecycle_output.py",
    "preparation_capture.py",
    "log_config.py",
    "logs_cli.py",
    "tui.py",
    "tui_app.py",
    "tui_clipboard.py",
    "tui_backend.py",
    "tui_fix_dialog.py",
    "tui_limits.py",
    "tui_limit_apply.py",
    "tui_resource_fix.py",
    "tui_status.py",
    "tui_settings.py",
    "tui_logs.py",
    "tui_sessions.py",
    "tui_terminal.py",
    "tui_storage.py",
    "tui_operations.py",
    "tui_management.py",
    "tui_operation_io.py",
    "tui_backup_workflow.py",
    "tui_notifications.py",
    "session_backups.py",
    "version_info.py",
    "paths.py",
    "workspace_identity.py",
    "installation.py",
    "install_ownership.py",
    "install_removal.py",
    "uninstall_cli.py",
    "uninstall_plan.py",
    "uninstall_review.py",
    "uninstall_recovery.py",
    "uninstall_tty.py",
    "workspace_uninstall.py",
    "workspace_podman.py",
    "updater.py",
    "update_channels.py",
    "package_updates.py",
    "install.py",
)
STUDIO_RUNTIME_FILES = (
    "studio_init_offer.py",
    "studio_session_provenance.py",
    "studio_stopped_projection.py",
    "studio_stopped_restore.py",
    "studio_stopped_writer.py",
    "web_sessions.py",
    "web_sessions.js",
    "web_sessions.css",
    "web_studio_attach.py",
    "web_studio_commands.py",
    "web_studio_file_preview.py",
    "web_ssh.py",
    "web_manager_access.py",
    "web_manager_join.py",
    "web_manager_data.py",
    "web_manager_document_reads.py",
    "web_manager_operations.py",
    "web_manager_settings.py",
    "web_manager_settings_proposals.py",
    "web_manager_settings_panel.mjs",
    "web_manager_backup_review.py",
    "web_manager_workspace_actions.py",
    "web_manager_archive_receiver.py",
    "web_manager_workspace_proposals.py",
    "web_manager_session_actions.py",
    "web_manager_resident_sessions.py",
    "web_manager_tree_preflight.py",
    "web_manager_session_proposals.py",
    "web_manager_reservations.py",
    "web_manager_acceptors.py",
    "web_manager_owner.py",
    "web_manager_foreground.py",
    "web_manager_foreground_settings.py",
    "web_manager_retained.py",
    "web_manager_ingress.py",
    "web_manager_page.py",
    "web_manager_possession.py",
    "web_manager_native_pair.py",
    "web_manager_native_events.py",
    "web_manager_stock_session.py",
    "web_manager_stock_send.py",
    "web_manager_stock_composer.py",
    "web_manager_reads.py",
    "web_manager_read_panels.mjs",
    "web_manager_logs_copy.mjs",
    "web_manager_session_panel.mjs",
    "web_manager_bootstrap.mjs",
    "web_manager_live_panels.mjs",
    "web_manager_slash.mjs",
    "web_manager_studio.css",
    "web_manager_frame_bootstrap.mjs",
    "web_manager_operation_panels.mjs",
    "web_manager_terminal.py",
    "web_manager_terminal_view.py",
    "web_manager_terminal_frames.py",
    "web_manager_terminal_commands.py",
    "web_manager_terminal_stream.py",
    "web_manager_terminal_browser.py",
    "web_manager_resident_terminal.py",
    "web_manager_terminal_selection.py",
    "web_manager_terminal_panel.mjs",
    "web_manager_terminal_handoff.mjs",
    "web_manager_terminal_window.mjs",
    "web_manager_terminal_viewport.mjs",
    "web_studio_shell.css",
    "web_studio_shell.mjs",
    "web_studio_transcript.css",
    "web_studio_transcript.mjs",
    "web_studio_composer.css",
    "web_studio_composer.mjs",
    "web_studio_conversation.py",
    "web_studio_read.py",
    "web_studio_selection.py",
    "web_studio_send.py",
    "web_guest_duplex_exec.py",
    "web_guest_duplex_host.py",
    "web_guest_duplex_worker.py",
    "web_guest_worker_drain.py",
    "web_studio_guest.py",
    "web_studio_attach_exchange.py",
    "web_studio_guest_binding.py",
    "web_studio_guest_cookie_duplex.py",
    "web_studio_guest_gateway.py",
    "web_studio_guest_http.py",
    "web_studio_guest_ingress.py",
    "web_studio_guest_native.py",
    "web_studio_guest_live_history.py",
    "web_studio_guest_restore_delta.py",
    "web_studio_guest_restore_apply.py",
    "web_studio_guest_host_history.py",
    "web_studio_guest_passive_stop.py",
    "web_studio_installed.py",
    "web_studio_host_static_config.py",
    "web_studio_provider_metadata.py",
    "web_studio_provider_endpoint.py",
    "web_studio_provider_https.py",
    "web_studio_guest_startup_inputs.py",
    "web_studio_guest_static_config.py",
    "web_studio_guest_native_entry.py",
    "web_studio_guest_native_host.py",
    "web_studio_guest_owner_coordinator.py",
    "web_studio_guest_resident_producer.py",
    "web_studio_guest_resident_carrier.py",
    "web_studio_guest_resident_authority.py",
    "web_studio_guest_prepared_profile.py",
    "web_studio_guest_prepared_supervisor.py",
    "web_studio_guest_prepared_terminal.py",
    "web_studio_guest_prepared_wire.py",
    "web_studio_guest_prepared_work.py",
    "web_studio_guest_root_preflight.py",
    "web_studio_guest_prepared_carrier.py",
    "web_studio_guest_terminal_attachment.py",
    "web_studio_guest_terminal_authority.py",
    "web_studio_guest_terminal_carrier.py",
    "web_studio_guest_terminal_exit.py",
    "web_studio_guest_terminal_loan.py",
    "web_studio_guest_terminal_oci.py",
    "web_studio_guest_terminal_oci_load.py",
    "web_studio_guest_crun_trace.py",
    "web_studio_guest_terminal_issuer.py",
    "web_studio_guest_terminal_peer.py",
    "web_studio_guest_terminal_sibling.py",
    "studio_terminal_first_exec.py",
    "studio_terminal_shell_view.py",
    "studio_terminal_placement.py",
    "studio_terminal_size.py",
    "web_studio_guest_read.py",
    "web_studio_guest_selection.py",
    "web_studio_guest_send.py",
    "web_named_studio_client.mjs",
    "web_named_foreground.py",
    "web_named_handoff_client.mjs",
    "web_named_http.py",
    "web_named_launch.py",
    "web_named_login.html",
    "web_named_login.css",
    "web_named_login.mjs",
    "web_named_login_slot.mjs",
    "web_named_services.py",
    "web_named_site_lifecycle.py",
    "web_named_studio_chat.py",
    "web_named_studio_catalog.py",
    "web_named_studio_entry.mjs",
    "web_named_studio_selection.py",
    "web_named_studio_ui.py",
    "web_enrollment.py",
    "web_enrollment_commit.py",
    "web_enrollment_ingress.py",
    "web_pake_client.mjs",
    "web_pake_profile.py",
    "web_registration_worker.py",
    "web_history.py",
)
RUNTIME_FILES = CORE_RUNTIME_FILES + STUDIO_RUNTIME_FILES
RESOURCE_FILES = (
    "install.sh",
    "README.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "LICENSE",
    "NOTICE",
)
PROGRAM_FILES = RUNTIME_FILES + RESOURCE_FILES


STUDIO_ENTRY_FILES = (
    "web_studio_attach.py",
    "web_studio_installed.py",
    "web_ssh.py",
)


def studio_installed(root):
    """Return True when Studio server/UI entry modules exist in root."""
    base = Path(root)
    return all((base / name).is_file() for name in STUDIO_ENTRY_FILES)


def release_program_files(*, with_studio=True):
    """Return the exact program files staged into an immutable release."""
    return PROGRAM_FILES if with_studio else CORE_RUNTIME_FILES + RESOURCE_FILES


MANUAL_FILES = (
    "cli.md",
    "oc-box.1",
    "oc-box.texi",
    "oc-box.info",
    "opencode-2.md",
    "ui-state.md",
    "host-plugins.md",
    "tui.md",
    "update-channels.md",
    "web-shell.md",
    "host-clipboard-testing.md",
)
COMPLETION_FILE = "completions/oc-box"


def source_file(source, name):
    source = source_root(source)
    return (runtime_root(source) if name in RUNTIME_FILES else source) / name


def atomic_file(path, content, mode=0o644, *, replace=True):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".oc-box-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            os.fchmod(stream.fileno(), mode)
            stream.flush()
            os.fsync(stream.fileno())
            if replace:
                os.replace(temporary, path)
            else:
                os.link(temporary, path, follow_symlinks=False)
                os.unlink(temporary)
            temporary = None
            info = os.fstat(stream.fileno())
            return info.st_dev, info.st_ino, info.st_ctime_ns
    finally:
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)


def _activate_link(temporary, destination, target, *, directory=False):
    temporary.unlink(missing_ok=True)
    temporary.symlink_to(target, target_is_directory=directory)
    fd = os.open(temporary, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.replace(temporary, destination)
        info = os.fstat(fd)
        return info.st_dev, info.st_ino, info.st_ctime_ns
    finally:
        os.close(fd)


def optional_crypto_runtime(release):
    """Install the maintained optional library without touching host Python.

    Resolve dependencies through a throwaway venv, then copy their wheels into
    this release's private directory. No project/user/system site installation.
    """
    with tempfile.TemporaryDirectory(prefix="oc-box-crypto-build-") as temporary:
        environment = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(temporary),
            "LANG": "C.UTF-8",
            "PYTHONNOUSERSITE": "1",
            "PIP_REQUIRE_VIRTUALENV": "1",
            "PIP_CONFIG_FILE": "/dev/null",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        }
        tools = Path(temporary) / "venv"
        # Match POSIX `python -m venv` so a relocatable interpreter keeps its stdlib.
        venv.EnvBuilder(with_pip=True, symlinks=True).create(tools)
        result = subprocess.run(
            [
                str(tools / "bin/python"),
                "-I",
                "-m",
                "pip",
                "--isolated",
                "install",
                "--index-url",
                "https://pypi.org/simple",
                "--only-binary=:all:",
                "--no-cache-dir",
                "--target",
                str(release / "vault-deps"),
                "cryptography>=51.0.1",
            ],
            cwd=temporary,
            env=environment,
            capture_output=True,
            text=True,
            timeout=180,
        )
        if result.returncode:
            raise ValueError(
                "Optional vault crypto installation failed; no launcher was switched. Install a supported cryptography wheel or use the unchanged env-file workflow."
            )


def optional_tui_runtime(release):
    """Explicit optional feature; never install into host Python site packages."""
    with tempfile.TemporaryDirectory(prefix="oc-box-tui-build-") as temporary:
        environment = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(temporary),
            "LANG": "C.UTF-8",
            "PYTHONNOUSERSITE": "1",
            "PIP_REQUIRE_VIRTUALENV": "1",
            "PIP_CONFIG_FILE": "/dev/null",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        }
        tools = Path(temporary) / "venv"
        venv.EnvBuilder(with_pip=True, symlinks=True).create(tools)
        result = subprocess.run(
            [
                str(tools / "bin/python"),
                "-I",
                "-m",
                "pip",
                "--isolated",
                "install",
                "--index-url",
                "https://pypi.org/simple",
                "--only-binary=:all:",
                "--no-cache-dir",
                "--target",
                str(release / "tui-deps"),
                "textual>=8.2.8,<9",
                "pyte>=0.8.2,<0.9",
            ],
            cwd=temporary,
            env=environment,
            capture_output=True,
            text=True,
            timeout=180,
        )
        if result.returncode:
            raise ValueError(
                "Optional TUI installation failed; no launcher was switched."
            )


def _lock_file(path, flags):
    return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)


KEEP_PREVIOUS_RELEASES = 1
_MAX_PRUNE_DEPTH = 64
_MAX_BUILD_INFO_BYTES = 65536
_MAX_ROLLBACK_ASSET_BYTES = 8 * 1024 * 1024
_MAX_PROC_LOCKS_BYTES = 4 * 1024 * 1024
_ACTIVE_NAME_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}")
_PATH_FLAGS = getattr(os, "O_PATH", os.O_RDONLY) | os.O_NOFOLLOW | os.O_CLOEXEC
_READ_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_OPEN_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _flock_in_use_readonly(lock_info):
    """Fail-closed /proc/locks probe for BSD flock holders without taking LOCK_EX."""
    try:
        with open("/proc/locks", "rb") as stream:
            raw = stream.read(_MAX_PROC_LOCKS_BYTES + 1)
    except OSError:
        return True
    if len(raw) > _MAX_PROC_LOCKS_BYTES:
        return True
    target_maj = os.major(lock_info.st_dev)
    target_min = os.minor(lock_info.st_dev)
    target_ino = lock_info.st_ino
    for line in raw.decode("ascii", errors="ignore").splitlines():
        parts = line.split()
        if len(parts) < 6 or parts[1] != "FLOCK":
            continue
        ident = parts[5].split(":")
        if len(ident) != 3:
            continue
        try:
            maj, mn, ino = int(ident[0], 16), int(ident[1], 16), int(ident[2], 10)
        except ValueError:
            continue
        if ino != target_ino:
            continue
        if (maj, mn) == (target_maj, target_min) or (target_maj == 0 and maj == 0):
            return True
    return False


def _dir_entry_stat(parent_fd, name):
    return os.lstat(name, dir_fd=parent_fd)


def _read_verified_file(parent_fd, name, *, root_dev, uid, max_bytes, mode=None):
    """Read bounded bytes from a regular owned file under parent_fd without following symlinks."""
    fd = None
    try:
        fd = os.open(name, _READ_FILE_FLAGS, dir_fd=parent_fd)
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != uid
            or info.st_dev != root_dev
            or info.st_size > max_bytes
            or (mode is not None and stat.S_IMODE(info.st_mode) != mode)
        ):
            return None
        with os.fdopen(fd, "rb") as stream:
            fd = None
            raw = stream.read(max_bytes + 1)
        if len(raw) > max_bytes:
            return None
        return info, raw
    except OSError:
        return None
    finally:
        if fd is not None:
            os.close(fd)


def _inspect_release_dir(cand_fd, *, root_dev, uid, require_strict_modes=False):
    """Return (mtime_ns, build_dict) if cand_fd is an owned oc-box release dir, else None."""
    try:
        dir_info = os.fstat(cand_fd)
    except OSError:
        return None
    if (
        not stat.S_ISDIR(dir_info.st_mode)
        or dir_info.st_uid != uid
        or dir_info.st_dev != root_dev
        or (require_strict_modes and stat.S_IMODE(dir_info.st_mode) & 0o077 != 0)
    ):
        return None
    py_fd = None
    try:
        py_fd = os.open("oc_box.py", _READ_FILE_FLAGS, dir_fd=cand_fd)
        py_info = os.fstat(py_fd)
        if (
            not stat.S_ISREG(py_info.st_mode)
            or py_info.st_uid != uid
            or py_info.st_dev != root_dev
            or (require_strict_modes and stat.S_IMODE(py_info.st_mode) != 0o644)
        ):
            return None
    except OSError:
        return None
    finally:
        if py_fd is not None:
            os.close(py_fd)
    meta = _read_verified_file(
        cand_fd,
        "build-info.json",
        root_dev=root_dev,
        uid=uid,
        max_bytes=_MAX_BUILD_INFO_BYTES,
        mode=0o644 if require_strict_modes else None,
    )
    if meta is None:
        return None
    meta_info, raw = meta
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if (
        not isinstance(parsed, dict)
        or not isinstance(parsed.get("version"), str)
        or not parsed["version"]
        or not isinstance(parsed.get("commit"), str)
    ):
        return None
    return max(dir_info.st_mtime_ns, meta_info.st_mtime_ns), parsed


def _is_verified_release_dir(cand_fd, *, root_dev, uid):
    """Return mtime_ns if cand_fd is an owned oc-box release dir, else None."""
    inspected = _inspect_release_dir(cand_fd, root_dev=root_dev, uid=uid)
    return None if inspected is None else inspected[0]


def _legacy_release_in_use(release_path, *, uid):
    """Fail-safe /proc scan for pre-USE_LOCK legacy releases; True means keep."""
    needle = os.fsencode(str(release_path))
    needle_slash = needle + b"/"
    needle_nul = needle + b"\x00"
    try:
        entries = os.listdir("/proc")
    except OSError:
        return True
    my_pid = str(os.getpid())
    if my_pid not in entries:
        return True
    for entry in entries:
        if not entry.isdigit() or entry == my_pid:
            continue
        proc_dir = "/proc/" + entry
        try:
            proc_info = os.stat(proc_dir)
        except (FileNotFoundError, ProcessLookupError):
            continue
        except OSError:
            return True
        if proc_info.st_uid != uid:
            continue
        try:
            with open(proc_dir + "/cmdline", "rb") as stream:
                cmdline = stream.read(65536)
        except (FileNotFoundError, ProcessLookupError):
            continue
        except OSError:
            return True
        if needle_slash in cmdline or needle_nul in cmdline or cmdline.endswith(needle):
            return True
    return False


def _rmtree_dir_fd(dir_fd, *, root_dev, uid, skip=frozenset(), depth=0):
    """Recursively clear dir_fd without following symlinks or crossing mounts."""
    if depth > _MAX_PRUNE_DEPTH:
        raise OSError("Release directory exceeded safe recursion depth.")
    for name in os.listdir(dir_fd):
        if name in skip:
            continue
        info = _dir_entry_stat(dir_fd, name)
        if info.st_dev != root_dev:
            raise OSError("Refusing to cross filesystem boundary during release prune.")
        if info.st_uid != uid:
            raise OSError("Refusing to remove foreign-owned entry.")
        if stat.S_ISDIR(info.st_mode):
            child_fd = os.open(name, _OPEN_DIR_FLAGS, dir_fd=dir_fd)
            try:
                child_info = os.fstat(child_fd)
                if (
                    not stat.S_ISDIR(child_info.st_mode)
                    or child_info.st_dev != root_dev
                    or child_info.st_uid != uid
                ):
                    raise OSError("Directory changed during release prune.")
                _rmtree_dir_fd(child_fd, root_dev=root_dev, uid=uid, depth=depth + 1)
            finally:
                os.close(child_fd)
            os.rmdir(name, dir_fd=dir_fd)
        else:
            os.unlink(name, dir_fd=dir_fd)


def _prune_releases_detailed(
    releases_dir,
    *,
    active_release,
    keep_previous=KEEP_PREVIOUS_RELEASES,
    dry_run=False,
    releases_fd=None,
):
    """Inspect or remove unused old immutable releases without disturbing running ones."""
    if __package__:
        from . import install_ownership
    else:
        import install_ownership

    result = {"removed": 0, "in_use": 0, "skipped": 0}
    if type(keep_previous) is not int or keep_previous < 0:
        return result
    uid = os.geteuid()
    active_name = Path(active_release).name
    owned_fd = releases_fd is None
    if owned_fd:
        try:
            releases_fd = os.open(releases_dir, _OPEN_DIR_FLAGS)
        except OSError:
            return result
    try:
        try:
            root_info = os.fstat(releases_fd)
            if not stat.S_ISDIR(root_info.st_mode) or root_info.st_uid != uid:
                return result
            root_dev = root_info.st_dev
            entries = os.listdir(releases_fd)
        except OSError:
            return result
        candidates = []
        for name in entries:
            if name == active_name or name.startswith("."):
                continue
            try:
                cand_fd = os.open(name, _OPEN_DIR_FLAGS, dir_fd=releases_fd)
            except OSError:
                continue
            try:
                stamp = _is_verified_release_dir(cand_fd, root_dev=root_dev, uid=uid)
            finally:
                os.close(cand_fd)
            if stamp is not None:
                candidates.append((stamp, name))
        candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
        for _stamp, name in candidates[keep_previous:]:
            cand_fd = None
            path_fd = None
            lock_fd = None
            try:
                cand_fd = os.open(name, _OPEN_DIR_FLAGS, dir_fd=releases_fd)
                cand_info = os.fstat(cand_fd)
                if (
                    _is_verified_release_dir(cand_fd, root_dev=root_dev, uid=uid)
                    is None
                ):
                    result["skipped"] += 1
                    continue
                use_lock_name = install_ownership.USE_LOCK
                has_use_lock = True
                try:
                    path_fd = os.open(use_lock_name, _PATH_FLAGS, dir_fd=cand_fd)
                except FileNotFoundError:
                    has_use_lock = False
                if has_use_lock:
                    lock_info = os.fstat(path_fd)
                    if (
                        not stat.S_ISREG(lock_info.st_mode)
                        or lock_info.st_uid != uid
                        or lock_info.st_dev != root_dev
                        or lock_info.st_nlink != 1
                    ):
                        result["skipped"] += 1
                        continue
                    if dry_run:
                        # Strictly non-locking preview via /proc/locks so --check
                        # never blocks or aborts concurrent launchers' LOCK_SH|LOCK_NB.
                        if _flock_in_use_readonly(lock_info):
                            result["in_use"] += 1
                        else:
                            result["removed"] += 1
                        continue
                    lock_fd = os.open(
                        f"/proc/self/fd/{path_fd}", os.O_RDONLY | os.O_CLOEXEC
                    )
                    os.close(path_fd)
                    path_fd = None
                    reopened = os.fstat(lock_fd)
                    if (
                        reopened.st_dev,
                        reopened.st_ino,
                        reopened.st_nlink,
                    ) != (
                        lock_info.st_dev,
                        lock_info.st_ino,
                        1,
                    ):
                        result["skipped"] += 1
                        continue
                    try:
                        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        result["in_use"] += 1
                        continue
                    cur_info = _dir_entry_stat(cand_fd, use_lock_name)
                    cand_cur = _dir_entry_stat(releases_fd, name)
                    if (
                        cur_info.st_dev,
                        cur_info.st_ino,
                        cur_info.st_nlink,
                    ) != (
                        lock_info.st_dev,
                        lock_info.st_ino,
                        1,
                    ) or (cand_cur.st_dev, cand_cur.st_ino) != (
                        cand_info.st_dev,
                        cand_info.st_ino,
                    ):
                        result["skipped"] += 1
                        continue
                    _rmtree_dir_fd(
                        cand_fd,
                        root_dev=root_dev,
                        uid=uid,
                        skip=frozenset((use_lock_name,)),
                    )
                    os.unlink(use_lock_name, dir_fd=cand_fd)
                    os.close(lock_fd)
                    lock_fd = None
                else:
                    if _legacy_release_in_use(Path(releases_dir) / name, uid=uid):
                        result["in_use"] += 1
                        continue
                    if dry_run:
                        result["removed"] += 1
                        continue
                    _rmtree_dir_fd(cand_fd, root_dev=root_dev, uid=uid)
                os.close(cand_fd)
                cand_fd = None
                os.rmdir(name, dir_fd=releases_fd)
                result["removed"] += 1
            except OSError:
                result["skipped"] += 1
                continue
            finally:
                for fd in (lock_fd, path_fd, cand_fd):
                    if fd is not None:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
    finally:
        if owned_fd:
            os.close(releases_fd)
    return result


def prune_old_releases(
    releases_dir, *, active_release, keep_previous=KEEP_PREVIOUS_RELEASES
):
    """Remove unused old immutable releases safely without disturbing running ones."""
    return _prune_releases_detailed(
        releases_dir,
        active_release=active_release,
        keep_previous=keep_previous,
        dry_run=False,
    )["removed"]


def prune_installed_releases(home, *, active_release, check=False):
    """Remove all unused inactive GitHub releases under INSTALL_LOCK (keep_previous=0)."""
    if __package__:
        from . import host_file_open_policy
    else:
        import host_file_open_policy

    home = Path.home() if home is None else Path(home)
    target = home / host_file_open_policy.INSTALL_PATH
    releases = target / "releases"
    active_path = Path(active_release)
    active_name = active_path.name
    uid = os.geteuid()

    if not _ACTIVE_NAME_RE.fullmatch(active_name) or active_path.parent != releases:
        raise ValueError(
            "The active release does not reside inside this installation's releases directory."
        )
    try:
        target_fd = os.open(target, _OPEN_DIR_FLAGS)
    except OSError as exc:
        raise ValueError(
            "The oc-box installation root is unavailable or unsafe."
        ) from exc
    try:
        target_info = os.fstat(target_fd)
        if not stat.S_ISDIR(target_info.st_mode) or target_info.st_uid != uid:
            raise ValueError("The oc-box installation root is unavailable or unsafe.")
        target_dev = target_info.st_dev

        def _open_verified_releases():
            try:
                current_link = os.readlink("current", dir_fd=target_fd)
            except OSError as exc:
                raise ValueError(
                    "The active oc-box release link could not be verified."
                ) from exc
            if current_link != f"releases/{active_name}":
                raise ValueError(
                    "The active installation changed; run 'oc-box upgrade --prune' from the active launcher."
                )
            try:
                releases_fd = os.open("releases", _OPEN_DIR_FLAGS, dir_fd=target_fd)
            except OSError as exc:
                raise ValueError(
                    "The oc-box releases directory is unavailable or unsafe."
                ) from exc
            try:
                root_info = os.fstat(releases_fd)
                if (
                    not stat.S_ISDIR(root_info.st_mode)
                    or root_info.st_uid != uid
                    or root_info.st_dev != target_dev
                ):
                    raise ValueError(
                        "The oc-box releases directory ownership is invalid."
                    )
                return releases_fd
            except BaseException:
                os.close(releases_fd)
                raise

        if check:
            releases_fd = _open_verified_releases()
            try:
                return _prune_releases_detailed(
                    releases,
                    active_release=active_path,
                    keep_previous=0,
                    dry_run=True,
                    releases_fd=releases_fd,
                )
            finally:
                os.close(releases_fd)

        lock_name = host_file_open_policy.INSTALL_LOCK
        try:
            lock_fd = os.open(
                lock_name,
                os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                0o600,
                dir_fd=target_fd,
            )
        except OSError:
            raise ValueError(
                "The oc-box installation lock is unavailable or unsafe."
            ) from None
        try:
            lock_info = os.fstat(lock_fd)
            if (
                not stat.S_ISREG(lock_info.st_mode)
                or lock_info.st_uid != uid
                or lock_info.st_dev != target_dev
                or lock_info.st_nlink != 1
            ):
                raise ValueError("The oc-box installation lock is unsafe.")
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            cur_lock = _dir_entry_stat(target_fd, lock_name)
            if (cur_lock.st_dev, cur_lock.st_ino, cur_lock.st_nlink) != (
                lock_info.st_dev,
                lock_info.st_ino,
                1,
            ):
                raise ValueError("The oc-box installation lock changed.")
            releases_fd = _open_verified_releases()
            try:
                return _prune_releases_detailed(
                    releases,
                    active_release=active_path,
                    keep_previous=0,
                    dry_run=False,
                    releases_fd=releases_fd,
                )
            finally:
                os.close(releases_fd)
        finally:
            os.close(lock_fd)
    finally:
        os.close(target_fd)


def _inspect_rollback_candidate(
    cand_fd, *, root_dev, uid, use_lock_name, read_assets=False
):
    """Verify cand_fd is a complete, owned oc-box release and optionally read assets pinned."""
    inspected = _inspect_release_dir(
        cand_fd, root_dev=root_dev, uid=uid, require_strict_modes=True
    )
    if inspected is None:
        return None
    stamp, build = inspected
    use_fd = None
    try:
        use_fd = os.open(use_lock_name, _READ_FILE_FLAGS, dir_fd=cand_fd)
        use_info = os.fstat(use_fd)
        if (
            not stat.S_ISREG(use_info.st_mode)
            or use_info.st_uid != uid
            or use_info.st_dev != root_dev
            or use_info.st_nlink != 1
            or use_info.st_size != 0
            or stat.S_IMODE(use_info.st_mode) != 0o600
        ):
            return None
    except OSError:
        return None
    finally:
        if use_fd is not None:
            os.close(use_fd)

    present_links = set()
    for name in (*PROGRAM_FILES, "build-info.json", "docs", "completions"):
        try:
            entry_info = os.lstat(name, dir_fd=cand_fd)
        except FileNotFoundError:
            continue
        except OSError:
            return None
        if (
            stat.S_ISLNK(entry_info.st_mode)
            or entry_info.st_uid != uid
            or entry_info.st_dev != root_dev
        ):
            return None
        if name in ("docs", "completions"):
            if not stat.S_ISDIR(entry_info.st_mode):
                return None
        elif not stat.S_ISREG(entry_info.st_mode):
            return None
        present_links.add(name)
    if not {"oc_box.py", "build-info.json", "docs", "completions"} <= present_links:
        return None

    assets = {}
    for folder, filename in (
        ("docs", "oc-box.1"),
        ("docs", "oc-box.info"),
        ("completions", "oc-box"),
    ):
        sub_fd = None
        try:
            sub_fd = os.open(folder, _OPEN_DIR_FLAGS, dir_fd=cand_fd)
            sub_info = os.fstat(sub_fd)
            if (
                not stat.S_ISDIR(sub_info.st_mode)
                or sub_info.st_uid != uid
                or sub_info.st_dev != root_dev
            ):
                return None
            if read_assets:
                loaded = _read_verified_file(
                    sub_fd,
                    filename,
                    root_dev=root_dev,
                    uid=uid,
                    max_bytes=_MAX_ROLLBACK_ASSET_BYTES,
                )
                if loaded is None:
                    return None
                assets[f"{folder}/{filename}"] = loaded[1]
            else:
                file_fd = None
                try:
                    file_fd = os.open(filename, _READ_FILE_FLAGS, dir_fd=sub_fd)
                    file_info = os.fstat(file_fd)
                    if (
                        not stat.S_ISREG(file_info.st_mode)
                        or file_info.st_uid != uid
                        or file_info.st_dev != root_dev
                        or file_info.st_size > _MAX_ROLLBACK_ASSET_BYTES
                    ):
                        return None
                finally:
                    if file_fd is not None:
                        os.close(file_fd)
        except OSError:
            return None
        finally:
            if sub_fd is not None:
                os.close(sub_fd)
    return stamp, build, present_links, assets


def rollback_release(home, *, active_release, check=False):
    """Switch the active GitHub launcher back to the most recent retained release."""
    if __package__:
        from . import host_file_open_policy, install_ownership
    else:
        import host_file_open_policy
        import install_ownership

    home = Path.home() if home is None else Path(home)
    target = home / host_file_open_policy.INSTALL_PATH
    releases = target / "releases"
    active_path = Path(active_release)
    active_name = active_path.name
    uid = os.geteuid()

    try:
        target_fd = os.open(target, _OPEN_DIR_FLAGS)
    except OSError as exc:
        raise ValueError(
            "The oc-box installation root is unavailable or unsafe."
        ) from exc
    try:
        target_info = os.fstat(target_fd)
        if not stat.S_ISDIR(target_info.st_mode) or target_info.st_uid != uid:
            raise ValueError("The oc-box installation root is unavailable or unsafe.")
        target_dev = target_info.st_dev
        if active_path.parent != releases:
            raise ValueError(
                "The active release does not reside inside this installation's releases directory."
            )

        def _select_and_verify(*, read_assets):
            try:
                current_link = os.readlink("current", dir_fd=target_fd)
            except OSError as exc:
                raise ValueError(
                    "The active oc-box release link could not be verified."
                ) from exc
            if current_link != f"releases/{active_name}":
                raise ValueError(
                    "The active installation changed; run 'oc-box upgrade --rollback' from the active launcher."
                )
            try:
                releases_fd = os.open("releases", _OPEN_DIR_FLAGS, dir_fd=target_fd)
            except OSError as exc:
                raise ValueError(
                    "No previous installed oc-box release is available for rollback."
                ) from exc
            try:
                root_info = os.fstat(releases_fd)
                if (
                    not stat.S_ISDIR(root_info.st_mode)
                    or root_info.st_uid != uid
                    or root_info.st_dev != target_dev
                ):
                    raise ValueError(
                        "The oc-box releases directory ownership is invalid."
                    )
                candidates = []
                for name in os.listdir(releases_fd):
                    if name == active_name or name.startswith("."):
                        continue
                    try:
                        cand_fd = os.open(name, _OPEN_DIR_FLAGS, dir_fd=releases_fd)
                    except OSError:
                        continue
                    try:
                        inspected = _inspect_rollback_candidate(
                            cand_fd,
                            root_dev=target_dev,
                            uid=uid,
                            use_lock_name=install_ownership.USE_LOCK,
                            read_assets=False,
                        )
                    finally:
                        os.close(cand_fd)
                    if inspected is not None:
                        stamp, build, _links, _assets = inspected
                        candidates.append((stamp, name, build))
                if not candidates:
                    raise ValueError(
                        "No previous installed oc-box release is available for rollback."
                    )
                candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
                _stamp, chosen_name, chosen_build = candidates[0]
                chosen = releases / chosen_name
                if not read_assets:
                    return chosen, chosen_build, set(), {}
                cand_fd = os.open(chosen_name, _OPEN_DIR_FLAGS, dir_fd=releases_fd)
                try:
                    verified = _inspect_rollback_candidate(
                        cand_fd,
                        root_dev=target_dev,
                        uid=uid,
                        use_lock_name=install_ownership.USE_LOCK,
                        read_assets=True,
                    )
                    if verified is None:
                        raise ValueError(
                            "The previous oc-box release changed before rollback; nothing was changed."
                        )
                    _stamp2, verified_build, present_links, assets = verified
                    policy = "host_file_open_policy.py"
                    if policy in present_links:
                        loaded = _read_verified_file(
                            cand_fd,
                            policy,
                            root_dev=target_dev,
                            uid=uid,
                            max_bytes=_MAX_ROLLBACK_ASSET_BYTES,
                        )
                        if loaded is None:
                            raise ValueError(
                                "The previous oc-box release changed before rollback; nothing was changed."
                            )
                        assets[policy] = loaded[1]
                    return chosen, verified_build, present_links, assets
                finally:
                    os.close(cand_fd)
            finally:
                os.close(releases_fd)

        if check:
            chosen, chosen_build, _, _ = _select_and_verify(read_assets=False)
            return chosen, chosen_build

        for name in (*PROGRAM_FILES, "build-info.json", "current"):
            destination = target / name
            if destination.is_dir() and not destination.is_symlink():
                raise ValueError(f"Unexpected directory in installation: {name}")
        binary = home / host_file_open_policy.LAUNCHER
        if binary.is_dir() and not binary.is_symlink():
            raise ValueError("Unexpected directory at launcher path.")

        with open(
            target / host_file_open_policy.INSTALL_LOCK,
            "a+",
            opener=_lock_file,
        ) as lock:
            lock_info = os.fstat(lock.fileno())
            if (
                not stat.S_ISREG(lock_info.st_mode)
                or lock_info.st_uid != uid
                or lock_info.st_dev != target_dev
            ):
                raise ValueError("The oc-box installation lock is unsafe.")
            fcntl.flock(lock, fcntl.LOCK_EX)
            chosen, chosen_build, present_links, assets = _select_and_verify(
                read_assets=True
            )
            # An older release refuses to update over a wrapper it does not know.
            recorded = host_file_open_policy.LAUNCHER_MARK in assets.get(
                "host_file_open_policy.py", b""
            )
            wrapper = (
                host_file_open_policy.launcher_bytes(
                    chosen, host_file_open_policy.recorded_interpreter()
                )
                if recorded
                else host_file_open_policy.legacy_launcher_bytes(chosen)
            )
            man = home / ".local/share/man/man1/oc-box.1"
            info = home / ".local/share/info/oc-box.info"
            completion = home / ".local/share/bash-completion/completions/oc-box"
            atomic_file(man, assets["docs/oc-box.1"])
            atomic_file(info, assets["docs/oc-box.info"])
            atomic_file(completion, assets["completions/oc-box"])
            current = target / "current"
            _activate_link(
                target / ".current-next",
                current,
                chosen.relative_to(target),
                directory=True,
            )
            try:
                atomic_file(binary, wrapper, 0o755)
            except OSError:
                try:
                    _activate_link(
                        target / ".current-next",
                        current,
                        active_path.relative_to(target),
                        directory=True,
                    )
                except OSError:
                    pass
                raise
            for name in (*PROGRAM_FILES, "build-info.json", "docs", "completions"):
                destination = target / name
                if name in present_links:
                    if destination.is_dir() and not destination.is_symlink():
                        continue
                    _activate_link(
                        target / (".next-" + name),
                        destination,
                        "current/" + name,
                        directory=name in ("docs", "completions"),
                    )
                else:
                    try:
                        if os.readlink(name, dir_fd=target_fd) == "current/" + name:
                            os.unlink(name, dir_fd=target_fd)
                    except OSError:
                        pass
            # Reconcile saved feature preferences with the rolled-back release so
            # subsequent upgrades/reinstalls do not re-apply aborted changes.
            features_meta = _read_verified_file(
                target_fd,
                "update-features.json",
                root_dev=target_dev,
                uid=uid,
                max_bytes=65536,
            )
            if features_meta is not None:
                has_vault = (chosen / "vault-support.json").is_file()
                has_tui = (chosen / "tui-support.json").is_file()
                has_studio = (
                    chosen / "studio-support.json"
                ).is_file() or studio_installed(chosen)
                reconciled = {
                    "vault": has_vault,
                    "tui": has_tui,
                    "studio": has_studio,
                }
                for fname, enabled in (
                    ("vault", has_vault),
                    ("tui", has_tui),
                    ("studio", has_studio),
                ):
                    if not enabled:
                        reconciled[fname + "_opt_out"] = True
                try:
                    atomic_file(
                        target / "update-features.json",
                        (json.dumps(reconciled) + "\n").encode(),
                        0o600,
                    )
                except OSError:
                    pass
            utility = shutil.which("install-info") or shutil.which(
                "install-info", path="/usr/sbin:/sbin"
            )
            if utility:
                try:
                    subprocess.run(
                        [utility, "--info-dir=" + str(info.parent), str(info)],
                        cwd="/",
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                except (OSError, subprocess.TimeoutExpired):
                    pass
            if not recorded:
                print(
                    "Note: the restored release uses the earlier launcher, which "
                    "looks python3 up on PATH. Until you upgrade, run oc-box only "
                    "with no project folder on PATH."
                )
            return chosen, chosen_build
    finally:
        os.close(target_fd)


@contextlib.contextmanager
def _owner_only_writes():
    """Create nothing that a group or others can write, whatever the umask."""
    previous = os.umask(0o077)
    os.umask(previous | 0o022)
    try:
        yield
    finally:
        os.umask(previous)


@_owner_only_writes()
def install(
    source,
    home=None,
    *,
    with_vault=False,
    with_tui=False,
    with_studio=True,
    remember_features=False,
    verified_release=False,
    expected_active=None,
):
    """Activate a release; only the verified bootstrap can enroll a new install."""
    # The build backend imports file inventories, not host enrollment policy.
    if __package__:
        from . import host_file_open_policy, install_ownership
    else:
        import host_file_open_policy
        import install_ownership
    source = source_root(source)
    if (source / "distribution.json").is_file():
        raise ValueError(
            "This copy is managed by a Python package installer; use pipx/uv/pip to upgrade, not install.py. The GitHub installer remains available separately."
        )
    home = Path.home() if home is None else Path(home)
    target = home / host_file_open_policy.INSTALL_PATH
    selected_files = release_program_files(with_studio=with_studio)
    # Validate all inputs before changing an existing installation.
    inputs = [
        *(source_file(source, name) for name in selected_files),
        *(source / "docs" / name for name in MANUAL_FILES),
        source / COMPLETION_FILE,
    ]
    for path in inputs:
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"Missing or nonregular installation file: {path.name}")
    build = get_version_info(source)
    interpreter = host_file_open_policy.recorded_interpreter()
    fresh = (
        host_file_open_policy.fresh_locations(home)
        if expected_active is None
        and verified_release
        and shutil.which("oc-box") is None
        else None
    )
    if expected_active is None:
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            # mkdir is the election point: a concurrent installer/updater or an
            # already existing empty root disqualifies this installer from marking.
            target.mkdir()
        except FileExistsError:
            fresh = None
    if target.is_symlink():
        raise ValueError("The oc-box installation root must not be a symlink.")
    features_path = target / "update-features.json"
    if remember_features and (features_path.is_symlink() or features_path.is_dir()):
        raise ValueError(
            "The oc-box feature preference file must not be a symlink or directory."
        )
    root_identity = (
        host_file_open_policy.new_root_identity(fresh) if fresh is not None else None
    )
    file_open_enabled = False
    with open(
        target / host_file_open_policy.INSTALL_LOCK,
        "a+" if expected_active is None else "r+",
        opener=_lock_file,
    ) as lock:
        lock_fd = lock.fileno()
        if not stat.S_ISREG(os.fstat(lock_fd).st_mode):
            raise ValueError("The oc-box installation lock must be a regular file.")
        fcntl.flock(lock, fcntl.LOCK_EX)
        if expected_active is not None:
            install_ownership.require_activation(home, expected_active, lock_fd=lock_fd)
        if fresh is not None and not host_file_open_policy.still_fresh(
            fresh, root_identity, lock_fd, initial=True
        ):
            fresh = None
        releases = target / "releases"
        releases.mkdir(exist_ok=True)
        if releases.is_symlink():
            raise ValueError("The oc-box releases directory must not be a symlink.")
        for name in (*PROGRAM_FILES, "build-info.json", "current"):
            destination = target / name
            if destination.is_dir() and not destination.is_symlink():
                raise ValueError(f"Unexpected directory in installation: {name}")
        if (target / "completions").exists() and not (
            target / "completions"
        ).is_symlink():
            raise ValueError(
                "Unexpected completion directory in installation; inspect it before reinstalling."
            )
        if (
            (target / "docs").is_dir()
            and not (target / "docs").is_symlink()
            and (target / "legacy-docs").exists()
        ):
            raise ValueError(
                "Both legacy manual directories exist; inspect the installation."
            )
        if remember_features and (features_path.is_symlink() or features_path.is_dir()):
            raise ValueError(
                "The oc-box feature preference file must not be a symlink or directory."
            )
        release = Path(
            tempfile.mkdtemp(
                prefix=(build.get("commit") or "local")[:12] + "-", dir=releases
            )
        )
        staged = release.lstat()
        activated = False
        try:
            atomic_file(release / install_ownership.USE_LOCK, b"", 0o600, replace=False)
            for name in selected_files:
                shutil.copyfile(source_file(source, name), release / name)
                (release / name).chmod(0o644)
            (release / "docs").mkdir()
            for name in MANUAL_FILES:
                shutil.copyfile(source / "docs" / name, release / "docs" / name)
                (release / "docs" / name).chmod(0o644)
            (release / "completions").mkdir()
            shutil.copyfile(source / COMPLETION_FILE, release / COMPLETION_FILE)
            (release / COMPLETION_FILE).chmod(0o644)
            atomic_file(
                release / "build-info.json",
                (json.dumps(build, indent=2) + "\n").encode(),
            )
            if with_vault:
                try:
                    optional_crypto_runtime(release)
                except subprocess.TimeoutExpired as exc:
                    raise ValueError(
                        "Optional vault dependency download timed out; existing installation retained."
                    ) from exc
                atomic_file(
                    release / "vault-support.json", b'{"optional_crypto": true}\n'
                )
            if with_tui:
                try:
                    optional_tui_runtime(release)
                except subprocess.TimeoutExpired as exc:
                    raise ValueError(
                        "Optional TUI installation timed out; existing installation retained."
                    ) from exc
                atomic_file(release / "tui-support.json", b'{"optional_tui": true}\n')
            if with_studio:
                atomic_file(
                    release / "studio-support.json", b'{"optional_studio": true}\n'
                )
            staging = install_ownership.capture_staged_inventory(
                home, release, staged=staged
            )
            if fresh is not None and not host_file_open_policy.still_fresh(
                fresh, root_identity, lock_fd
            ):
                fresh = None
            # Readers/install-info are optional: ship prebuilt manuals.
            man = home / ".local/share/man/man1/oc-box.1"
            info = home / ".local/share/info/oc-box.info"
            completion = home / ".local/share/bash-completion/completions/oc-box"
            outputs = {
                man: atomic_file(man, (release / "docs/oc-box.1").read_bytes()),
                info: atomic_file(info, (release / "docs/oc-box.info").read_bytes()),
                completion: atomic_file(
                    completion, (release / COMPLETION_FILE).read_bytes()
                ),
            }
            binary = home / host_file_open_policy.LAUNCHER
            # A running launcher keeps this exact immutable release path. It
            # never lazy-loads modules from a half-updated or newer directory.
            wrapper = host_file_open_policy.launcher_bytes(release, interpreter)
            # An automatic update is checked afterwards by the release that
            # started it, which only knows the wrapper it was installed with.
            earlier_wrapper = (
                expected_active is not None
                and binary.read_bytes().startswith(b"#!/bin/sh\nexec python3 ")
            )
            current = target / "current"
            outputs[current] = _activate_link(
                target / ".current-next",
                current,
                release.relative_to(target),
                directory=True,
            )
            activated = True
            # Preserve documented/legacy installed paths as pointers into the
            # current release, including build metadata and manual sources.
            selected_links = {*selected_files, "build-info.json", "docs", "completions"}
            for name in (*PROGRAM_FILES, "build-info.json", "docs", "completions"):
                destination = target / name
                if name in selected_links:
                    if destination.is_dir() and not destination.is_symlink():
                        # The old installer used a docs directory; keep it intact
                        # until it can be renamed, then replace only our directory.
                        if name != "docs":
                            raise ValueError(
                                f"Unexpected directory in installation: {name}"
                            )
                        legacy = target / "legacy-docs"
                        if legacy.exists():
                            raise ValueError(
                                "Both legacy manual directories exist; inspect the installation."
                            )
                        destination.rename(legacy)
                    outputs[destination] = _activate_link(
                        target / (".next-" + name),
                        destination,
                        "current/" + name,
                        directory=name in ("docs", "completions"),
                    )
                elif destination.is_symlink():
                    try:
                        if os.readlink(destination) == "current/" + name:
                            destination.unlink()
                    except OSError:
                        pass
            if fresh is not None and not host_file_open_policy.still_fresh(
                fresh, root_identity, lock_fd, auxiliary=False
            ):
                fresh = None
            if fresh is not None:
                # Do not qualify if a launcher appeared between the last check
                # and activation (for example from another package manager).
                try:
                    outputs[binary] = atomic_file(binary, wrapper, 0o755, replace=False)
                except OSError:
                    # Preserve normal activation when the filesystem cannot
                    # perform a no-replacement write. The default stays off.
                    fresh = None
            if fresh is None:
                outputs[binary] = atomic_file(binary, wrapper, 0o755)
            else:
                file_open_enabled = host_file_open_policy.record_fresh(
                    fresh, root_identity, lock_fd, release
                )
        finally:
            if not activated:
                shutil.rmtree(release)
        if earlier_wrapper:
            print(
                "Note: this release changes the installed launcher. The older version "
                "that started the update may report that it could not verify it; the "
                "new version starts on your next launch."
            )
        utility = shutil.which("install-info") or shutil.which(
            "install-info", path="/usr/sbin:/sbin"
        )
        if utility:
            try:
                result = subprocess.run(
                    [utility, "--info-dir=" + str(info.parent), str(info)],
                    cwd="/",
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                if result.returncode:
                    print(
                        "Note: Info index update failed; use 'info --file "
                        + str(info)
                        + "'."
                    )
            except (OSError, subprocess.TimeoutExpired):
                print(
                    "Note: Info index update unavailable; use 'info --file "
                    + str(info)
                    + "'."
                )
        recorded = install_ownership.record_inventory(
            home, release, outputs, lock_fd=lock_fd, staging=staging
        )
        if not recorded and (hint := install_ownership.shared_write_hint(home)):
            print(f"Note: automatic uninstall is unavailable. {hint}")
            print("Then install again.")
        pruned = prune_old_releases(releases, active_release=release)
        if remember_features and (
            not (with_vault and with_tui and with_studio) or features_path.exists()
        ):
            if features_path.is_symlink() or features_path.is_dir():
                raise ValueError(
                    "Release installed, but optional feature preferences could not be saved."
                )
            payload = {
                "vault": bool(with_vault),
                "tui": bool(with_tui),
                "studio": bool(with_studio),
            }
            for name, enabled in (
                ("vault", with_vault),
                ("tui", with_tui),
                ("studio", with_studio),
            ):
                if not enabled:
                    payload[name + "_opt_out"] = True
            try:
                atomic_file(
                    features_path,
                    (json.dumps(payload) + "\n").encode(),
                    0o600,
                )
            except OSError as exc:
                raise ValueError(
                    "Release installed, but optional feature preferences could not be saved."
                ) from exc
    print(f"Installed {binary} ({build['version']})")
    if pruned:
        print(f"Removed {pruned} unused old oc-box release(s).")
    if file_open_enabled:
        print(
            "Ctrl-click host file opening is on for supported native TUIs. "
            "Use --no-host-file-open to disable it for a client."
        )
    print(f"Installed manual pages: {man} and {info}")
    print(f"Installed Bash completion: {completion}")
    print("Enable in this Bash shell: source <(oc-box completion bash)")
    print(
        "Read with 'man oc-box' or 'info oc-box'; full reference: "
        + str(target / "docs/cli.md")
    )
    print("Ensure ~/.local/bin is on PATH. Use 'oc-box upgrade' for future updates.")
    return release

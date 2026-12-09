"""Stage complete user-local installations and atomically switch the launcher."""

import fcntl
import json
import os
from pathlib import Path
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

RUNTIME_FILES = (
    "oc_box.py",
    "dependencies.py",
    "private_memory.py",
    "opencode_compat.py",
    "opencode_v2_io.py",
    "native_preflight.py",
    "native_runtime_guard.py",
    "runtime_safeguard.py",
    "entrypoint_migration.py",
    "studio_init_offer.py",
    "studio_approval.py",
    "studio_session_provenance.py",
    "studio_stopped_projection.py",
    "studio_stopped_restore.py",
    "studio_stopped_writer.py",
    "guarded_discard.py",
    "guarded_purge.py",
    "purge_projection.py",
    "podman_config_layers.py",
    "stale_cleanup.py",
    "guarded_devices.py",
    "workspace_service.py",
    "web_attachments.py",
    "web_attachments.js",
    "web_sessions.py",
    "web_sessions.js",
    "web_sessions.css",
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
    "web_manager_stock_manifest.py",
    "web_manager_stock_session.py",
    "web_manager_stock_send.py",
    "web_manager_stock_composer.py",
    "web_manager_reads.py",
    "web_manager_read_panels.mjs",
    "web_manager_logs_copy.mjs",
    "web_manager_session_panel.mjs",
    "web_manager_bootstrap.mjs",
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
    "web_studio_guest_durable_fence.py",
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
    "web_studio_guest_native_control.py",
    "web_studio_guest_native_entry.py",
    "web_studio_guest_native_host.py",
    "web_studio_guest_native_retirement.py",
    "web_studio_guest_native_startup.py",
    "web_studio_compat.py",
    "web_studio_guest_owner.py",
    "web_studio_guest_owner_coordinator.py",
    "web_studio_guest_resident_producer.py",
    "web_studio_guest_resident_carrier.py",
    "web_studio_guest_resident_authority.py",
    "web_studio_guest_resident_supervisor.py",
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
    "web_named_stop_fence.py",
    "studio_registry.py",
    "web_named_studio_client.mjs",
    "web_tls.py",
    "web_local_origins.py",
    "web_handoff.py",
    "web_native_pair.py",
    "web_named_native_profile.py",
    "web_named_local.py",
    "web_named_headers.py",
    "web_named_account_assets.py",
    "web_named_bootstrap.py",
    "web_named_foreground.py",
    "web_named_handoff.py",
    "web_named_handoff_client.mjs",
    "web_named_http.py",
    "web_named_launch.py",
    "web_named_listeners.py",
    "web_named_login.html",
    "web_named_login.css",
    "web_named_login.mjs",
    "web_named_login_slot.mjs",
    "web_named_owner.py",
    "web_named_protocol.py",
    "web_named_relay.py",
    "web_named_services.py",
    "web_named_site_lifecycle.py",
    "web_named_studio_chat.py",
    "web_named_studio_catalog.py",
    "web_named_studio_entry.mjs",
    "web_named_studio_selection.py",
    "web_named_studio_ui.py",
    "web_named_transport.py",
    "web_bootstrap.py",
    "web_account_ingress.py",
    "web_app_ingress.py",
    "web_accounts.py",
    "web_enrollment.py",
    "web_enrollment_commit.py",
    "web_enrollment_ingress.py",
    "web_admission.py",
    "web_pake_client.mjs",
    "web_pake_flow.py",
    "web_pake_worker.py",
    "web_pake_profile.py",
    "web_registration_worker.py",
    "web_history.py",
    "oc-box-mark.png",
    "workspace_control.py",
    "history_overlap_archive.py",
    "history_overlap_binding.py",
    "history_overlap_domains.py",
    "history_overlap_engine.py",
    "history_overlap_engine_config.py",
    "history_overlap_guest.py",
    "history_overlap_host_env.py",
    "history_overlap_host_scratch.py",
    "history_overlap_io.py",
    "history_overlap_order.py",
    "history_overlap_pass.py",
    "history_overlap_remote.py",
    "history_overlap_transaction.py",
    "history_overlap_writer.py",
    "history_reader.py",
    "history_recovery.py",
    "history_volume_scratch.py",
    "history_write_intent.py",
    "interrupted_repair.py",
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
RESOURCE_FILES = (
    "install.sh",
    "README.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "LICENSE",
    "NOTICE",
)
PROGRAM_FILES = RUNTIME_FILES + RESOURCE_FILES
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
    environment = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(release),
        "LANG": "C.UTF-8",
        "PYTHONNOUSERSITE": "1",
        "PIP_REQUIRE_VIRTUALENV": "1",
        "PIP_CONFIG_FILE": "/dev/null",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
    }
    with tempfile.TemporaryDirectory(prefix="oc-box-crypto-build-") as temporary:
        tools = Path(temporary) / "venv"
        venv.EnvBuilder(with_pip=True).create(tools)
        result = subprocess.run(
            [
                str(tools / "bin/python"),
                "-m",
                "pip",
                "install",
                "--index-url",
                "https://pypi.org/simple",
                "--only-binary=:all:",
                "--no-cache-dir",
                "--target",
                str(release / "vault-deps"),
                "cryptography>=44",
            ],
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
    environment = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(release),
        "LANG": "C.UTF-8",
        "PYTHONNOUSERSITE": "1",
        "PIP_REQUIRE_VIRTUALENV": "1",
        "PIP_CONFIG_FILE": "/dev/null",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
    }
    with tempfile.TemporaryDirectory(prefix="oc-box-tui-build-") as temporary:
        tools = Path(temporary) / "venv"
        venv.EnvBuilder(with_pip=True).create(tools)
        result = subprocess.run(
            [
                str(tools / "bin/python"),
                "-m",
                "pip",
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


def install(
    source,
    home=None,
    *,
    with_vault=False,
    with_tui=False,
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
    # Validate all inputs before changing an existing installation.
    inputs = [
        *(source_file(source, name) for name in PROGRAM_FILES),
        *(source / "docs" / name for name in MANUAL_FILES),
        source / COMPLETION_FILE,
    ]
    for path in inputs:
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"Missing or nonregular installation file: {path.name}")
    build = get_version_info(source)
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
        release = Path(
            tempfile.mkdtemp(
                prefix=(build.get("commit") or "local")[:12] + "-", dir=releases
            )
        )
        staged = release.lstat()
        activated = False
        try:
            atomic_file(release / install_ownership.USE_LOCK, b"", 0o600, replace=False)
            for name in PROGRAM_FILES:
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
            wrapper = host_file_open_policy.launcher_bytes(release)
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
            for name in (*PROGRAM_FILES, "build-info.json", "docs", "completions"):
                destination = target / name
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
        utility = shutil.which("install-info") or shutil.which(
            "install-info", path="/usr/sbin:/sbin"
        )
        if utility:
            try:
                result = subprocess.run(
                    [utility, "--info-dir=" + str(info.parent), str(info)],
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
        install_ownership.record_inventory(
            home, release, outputs, lock_fd=lock_fd, staging=staging
        )
    print(f"Installed {binary} ({build['version']})")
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

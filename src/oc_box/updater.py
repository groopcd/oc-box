"""Public HTTPS/Git updates without forwarding provider/publishing credentials."""

import ast
from contextlib import ExitStack
import fcntl
from importlib import metadata
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
from urllib.parse import unquote, urlparse

if __package__:
    from . import dependencies, host_environment, install_ownership
    from .installation import _lock_file, atomic_file
    from .version_info import get_version_info
    from .update_channels import (
        ChannelError,
        REACTIVATED,
        available_releases,
        mutate_settings,
        parse_version,
        reinstall_advice,
        remember_channel,
        selected_channel,
        version_channel,
    )
else:
    import dependencies
    import host_environment
    import install_ownership
    from installation import _lock_file, atomic_file
    from version_info import get_version_info
    from update_channels import (
        ChannelError,
        REACTIVATED,
        available_releases,
        mutate_settings,
        parse_version,
        reinstall_advice,
        remember_channel,
        selected_channel,
        version_channel,
    )

UPSTREAM = "https://github.com/groopcd/oc-box.git"
BRANCH = "master"  # Legacy public constant; channel refs are always allowlisted.


UpdateError = ChannelError


def editable_source_root():
    """PEP 610 editable ownership is distinct from unrelated source checkouts."""
    try:
        value = metadata.distribution("oc-box").read_text("direct_url.json")
        if not value:
            return None
        direct = json.loads(value)
        url = urlparse(direct["url"])
        if (
            direct.get("dir_info", {}).get("editable") is True
            and url.scheme == "file"
            and not url.netloc
        ):
            return Path(unquote(url.path)).resolve()
    except (
        metadata.PackageNotFoundError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        OSError,
    ):
        pass
    return None


def package_managed(root):
    root = Path(root).resolve()
    return (root / "distribution.json").is_file() or editable_source_root() == root


def package_upgrade_message(root=None):
    if root is not None and editable_source_root() == Path(root).resolve():
        return (
            "This is an editable source installation. Update the source checkout and rerun "
            "your development command; the GitHub self-updater is disabled. "
            "Normal packaged installations upgrade through pipx/uv/pip."
        )
    prefix = Path(sys.prefix)
    if (prefix / "pipx_metadata.json").is_file():
        command = "pipx upgrade oc-box"
    elif (prefix / "uv-receipt.toml").is_file():
        command = "uv tool upgrade oc-box"
    else:
        import shlex

        command = shlex.join(
            [sys.executable, "-m", "pip", "install", "--upgrade", "oc-box"]
        )
    return (
        "This oc-box installation is Python-package managed. Update with: "
        + command
        + ". GitHub/curl installations still use 'oc-box upgrade'; choose one launcher on PATH."
    )


def public_git_env(temporary):
    # A positive allowlist prevents inherited credential helpers, token vars,
    # Git overrides, proxies, loader hooks, or project config from influencing
    # this anonymous fetch. The temporary HOME has no auth/config files.
    work = Path(temporary).resolve()
    if os.pathsep in str(work):
        raise UpdateError(
            "Git cannot isolate this temporary directory; use a different TMPDIR."
        )
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(temporary),
        "XDG_CONFIG_HOME": str(Path(temporary) / "config"),
        "LANG": "C.UTF-8",
        # Git looks past the current directory unless its parent is a ceiling.
        # The work directory is also a ceiling for commands run in its children.
        "GIT_CEILING_DIRECTORIES": os.pathsep.join((str(work.parent), str(work))),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "/bin/false",
        "PYTHONNOUSERSITE": "1",
    }
    return env


def git(arguments, temporary, *, timeout=30):
    command = [
        "git",
        "-c",
        "credential.helper=",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "http.followRedirects=false",
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.https.allow=always",
        *arguments,
    ]
    try:
        result = subprocess.run(
            command,
            cwd=temporary,
            env=public_git_env(temporary),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise UpdateError("Updating requires Git installed on the host.") from exc
    except subprocess.TimeoutExpired as exc:
        raise UpdateError(
            f"GitHub update operation exceeded {timeout}s; existing installation retained."
        ) from exc
    if result.returncode:
        raise UpdateError("GitHub public fetch failed; existing installation retained.")
    return result.stdout.strip()


def current_install(root):
    target = Path.home() / ".local/share/oc-box"
    return get_version_info(target if (target / "build-info.json").is_file() else root)


def _refuses_this_installation(release):
    """Whether a restored release is too old to upgrade from these folders.

    Releases before the personal-group rule refuse any group write, which a 002
    umask leaves on the installation folders.
    """
    if __package__:
        from . import host_file_open_policy as layout
    else:
        import host_file_open_policy as layout
    try:
        rules = (release / "host_file_open_policy.py").read_text(encoding="utf-8")
        home = Path.home()
        shared = any(
            (home / folder).stat().st_mode & 0o022
            for folder in (
                Path(".local"),
                Path(".local/share"),
                layout.INSTALL_PATH,
                layout.INSTALL_PATH / "releases",
                layout.LAUNCHER.parent,
            )
        )
    except (OSError, UnicodeError):
        return False
    return shared and "def writable_by_others(" not in rules


def _print_rollback_pause(release, *, check):
    command, channel, replaced = reinstall_advice(release)
    if _refuses_this_installation(release):
        print(
            "The restored release cannot upgrade or uninstall from these "
            "group-writable installation folders. To move forward again, rerun the "
            "verified installer.",
            flush=True,
        )
        return
    if check:
        print(
            "A rollback pauses uninstall and automatic updates. "
            "To restore them afterwards, run: " + command,
            flush=True,
        )
    else:
        print(
            "Uninstall and automatic updates are paused: a rollback does not update "
            "the restored release's install record.\n"
            "To restore them, run: " + command,
            flush=True,
        )
    effect = f"That installs the latest published {channel or 'oc-box'} release"
    if replaced:
        effect += f" and switches your update channel from {replaced} to {channel}"
    print(effect + ".", flush=True)


def rollback(root, *, check=False):
    """Switch an active GitHub installation back to its most recent retained release."""
    if __package__:
        from . import installation
    else:
        import installation

    if os.environ.get("OC_BOX_CONTAINER") == "1":
        raise UpdateError(
            "Run 'oc-box upgrade' on the host; the container cannot update its host launcher."
        )
    managed = package_managed(root)
    if managed:
        raise UpdateError(
            package_upgrade_message(root)
            + " Use your Python package manager to pin or reinstall an earlier version."
        )
    if not _regular_user():
        raise UpdateError(
            "Run oc-box upgrade on the host as your regular user, without sudo."
        )
    runtime = Path(root)
    home = Path.home()
    if install_ownership._runtime_home(runtime) != home:
        raise UpdateError(
            "Rollback applies only to an active GitHub installation, not a source checkout."
        )
    target = home / ".local/share/oc-box"
    if target.is_symlink():
        raise UpdateError("The oc-box installation root must not be a symlink.")

    def require_active():
        try:
            install_ownership.verify_active_launcher(home, runtime)
        except install_ownership.OwnershipError as exc:
            raise UpdateError(str(exc)) from None

    require_active()
    current = current_install(root)
    if check:
        try:
            _chosen, chosen_build = installation.rollback_release(
                home, active_release=runtime, check=True
            )
        except (OSError, ValueError) as exc:
            raise UpdateError(str(exc)) from exc
        print("Installed oc-box: " + current["version"], flush=True)
        print(
            "Rollback target: " + chosen_build["version"] + " (check only).",
            flush=True,
        )
        _print_rollback_pause(_chosen, check=True)
        return None
    try:
        lock = open(target / install_ownership.UPGRADE_LOCK, "a+", opener=_lock_file)
    except OSError as exc:
        raise UpdateError("The oc-box upgrade lock is unavailable or unsafe.") from exc
    with lock:
        lock_info = os.fstat(lock.fileno())
        if not stat.S_ISREG(lock_info.st_mode) or lock_info.st_uid != os.geteuid():
            raise UpdateError("The oc-box upgrade lock is unsafe.")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise UpdateError(
                "Another oc-box upgrade is in progress; retry later."
            ) from exc
        require_active()
        try:
            chosen, chosen_build = installation.rollback_release(
                home, active_release=runtime, check=False
            )
        except (OSError, ValueError) as exc:
            raise UpdateError(str(exc)) from exc
    print("Installed oc-box: " + current["version"], flush=True)
    print(
        f"Rolled back oc-box to {chosen_build['version']}; workspace data is not rolled back.",
        flush=True,
    )
    _print_rollback_pause(chosen, check=False)
    return chosen


def prune(root, *, check=False):
    """Remove all unused inactive local releases on an active GitHub installation."""
    if __package__:
        from . import installation
    else:
        import installation

    if os.environ.get("OC_BOX_CONTAINER") == "1":
        raise UpdateError(
            "Run 'oc-box upgrade' on the host; the container cannot update its host launcher."
        )
    managed = package_managed(root)
    if managed:
        raise UpdateError(
            package_upgrade_message(root)
            + " Release pruning applies only to GitHub installations."
        )
    if not _regular_user():
        raise UpdateError(
            "Run oc-box upgrade on the host as your regular user, without sudo."
        )
    runtime = Path(root)
    home = Path.home()
    if install_ownership._runtime_home(runtime) != home:
        raise UpdateError(
            "Release pruning applies only to an active GitHub installation, not a source checkout."
        )
    target = home / ".local/share/oc-box"
    if target.is_symlink():
        raise UpdateError("The oc-box installation root must not be a symlink.")

    def require_active():
        try:
            install_ownership.verify_active_launcher(home, runtime)
        except install_ownership.OwnershipError as exc:
            raise UpdateError(str(exc)) from None

    require_active()
    current = current_install(root)
    if check:
        try:
            summary = installation.prune_installed_releases(
                home, active_release=runtime, check=True
            )
        except (OSError, ValueError) as exc:
            raise UpdateError(str(exc)) from exc
        print("Installed oc-box: " + current["version"], flush=True)
        if not summary["removed"] and not summary["in_use"] and not summary["skipped"]:
            print("No unused old oc-box releases to prune (check only).", flush=True)
        else:
            if summary["removed"]:
                print(
                    f"Prunable unused old oc-box release(s): {summary['removed']} (check only).",
                    flush=True,
                )
            else:
                print(
                    "No unused old oc-box releases are immediately prunable (check only).",
                    flush=True,
                )
            if summary["in_use"]:
                print(
                    f"In-use old oc-box release(s) that would be kept: {summary['in_use']} (check only).",
                    flush=True,
                )
            if summary["skipped"]:
                print(
                    f"Unverified old oc-box release(s) that would be skipped: {summary['skipped']} (check only).",
                    flush=True,
                )
        return summary
    uid = os.geteuid()
    try:
        target_fd = os.open(target, installation._OPEN_DIR_FLAGS)
    except OSError:
        raise UpdateError(
            "The oc-box installation root is unavailable or unsafe."
        ) from None
    lock_fd = None
    try:
        target_info = os.fstat(target_fd)
        if not stat.S_ISDIR(target_info.st_mode) or target_info.st_uid != uid:
            raise UpdateError("The oc-box installation root is unavailable or unsafe.")
        target_dev = target_info.st_dev
        lock_name = install_ownership.UPGRADE_LOCK
        try:
            lock_fd = os.open(
                lock_name,
                os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                0o600,
                dir_fd=target_fd,
            )
        except OSError:
            raise UpdateError(
                "The oc-box upgrade lock is unavailable or unsafe."
            ) from None
        lock_info = os.fstat(lock_fd)
        if (
            not stat.S_ISREG(lock_info.st_mode)
            or lock_info.st_uid != uid
            or lock_info.st_dev != target_dev
            or lock_info.st_nlink != 1
        ):
            raise UpdateError("The oc-box upgrade lock is unsafe.")
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise UpdateError(
                "Another oc-box upgrade is in progress; retry later."
            ) from exc
        cur_lock = os.lstat(lock_name, dir_fd=target_fd)
        if (cur_lock.st_dev, cur_lock.st_ino, cur_lock.st_nlink) != (
            lock_info.st_dev,
            lock_info.st_ino,
            1,
        ):
            raise UpdateError("The oc-box upgrade lock changed.")
        require_active()
        try:
            summary = installation.prune_installed_releases(
                home, active_release=runtime, check=False
            )
        except (OSError, ValueError) as exc:
            raise UpdateError(str(exc)) from exc
    finally:
        if lock_fd is not None:
            os.close(lock_fd)
        os.close(target_fd)
    print("Installed oc-box: " + current["version"], flush=True)
    if summary["removed"]:
        print(f"Removed {summary['removed']} unused old oc-box release(s).", flush=True)
        if not summary["in_use"] and not summary["skipped"]:
            print(
                "Note: offline 'oc-box upgrade --rollback' is unavailable until another release is installed.",
                flush=True,
            )
    else:
        print("No unused old oc-box releases were removed.", flush=True)
    if summary["in_use"]:
        print(
            f"Kept {summary['in_use']} old oc-box release(s) still in use by running launcher(s).",
            flush=True,
        )
    if summary["skipped"]:
        print(
            f"Skipped {summary['skipped']} old oc-box release(s) that could not be verified safely.",
            flush=True,
        )
    return summary


OPTIONAL_FEATURES = ("vault", "tui", "studio")
_MAX_FEATURES_BYTES = 65536
_MAX_INSTALLER_BYTES = 1024 * 1024


def _studio_present(root):
    if __package__:
        from .installation import studio_installed
    else:
        from installation import studio_installed
    return studio_installed(root)


def _feature_present(current_root, name):
    if (current_root / (name + "-support.json")).is_file():
        return True
    if name == "studio":
        return _studio_present(current_root)
    return False


def _read_saved_features(target):
    path = target / "update-features.json"
    fd = None
    try:
        fd = os.open(
            path,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
        )
    except FileNotFoundError:
        return {}, None
    except OSError as exc:
        raise UpdateError("Cannot read retained optional-feature preferences.") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_FEATURES_BYTES:
            raise ValueError()
        with os.fdopen(fd, "rb") as stream:
            fd = None
            raw = stream.read(_MAX_FEATURES_BYTES + 1)
        if len(raw) > _MAX_FEATURES_BYTES:
            raise ValueError()
        saved = json.loads(raw.decode("utf-8"))
        if not isinstance(saved, dict) or any(
            type(v) is not bool for v in saved.values()
        ):
            raise ValueError()
        return saved, (raw, stat.S_IMODE(info.st_mode))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise UpdateError("Cannot read retained optional-feature preferences.") from exc
    finally:
        if fd is not None:
            os.close(fd)


def _save_feature_preferences(target, persisted):
    path = target / "update-features.json"
    if path.is_symlink() or path.is_dir():
        raise UpdateError(
            "The oc-box feature preference file is unsafe; preferences were not saved."
        )
    data = (json.dumps(persisted) + "\n").encode()
    _, existing = _read_saved_features(target)
    if existing is not None and existing == (data, 0o600):
        return
    try:
        atomic_file(path, data, 0o600)
    except OSError as exc:
        raise UpdateError(
            "Feature preferences could not be saved; inspect the installation."
        ) from exc


def _local_supports_removal(current_root, names):
    if not (current_root / "oc_box.py").is_file():
        return False
    try:
        opts = installer_options(current_root)
    except UpdateError:
        return False
    return all("--no-" + name in opts for name in names)


def _persisted_features(features, installed_root):
    """Encode retained feature state using only boolean values for older launchers."""
    persisted = {}
    for name in ("vault", "tui"):
        if features.get(name) is None:
            persisted[name] = (installed_root / (name + "-support.json")).is_file()
        else:
            persisted[name] = bool(features[name])
    if features.get("studio") is not None:
        persisted["studio"] = bool(features["studio"])
    elif _feature_present(installed_root, "studio"):
        persisted["studio"] = True
    for name in OPTIONAL_FEATURES:
        if features.get(name) is False:
            persisted[name + "_opt_out"] = True
    return persisted


def _validate_feature_requests(
    *,
    with_vault=False,
    with_tui=False,
    with_studio=False,
    without_vault=False,
    without_tui=False,
    without_studio=False,
):
    for name, add, remove in (
        ("vault", with_vault, without_vault),
        ("tui", with_tui, without_tui),
        ("studio", with_studio, without_studio),
    ):
        if add and remove:
            raise UpdateError(f"--{name} and --without-{name} cannot be combined.")


def upgrade(
    root,
    *,
    check=False,
    channel=None,
    with_vault=False,
    with_tui=False,
    with_studio=False,
    without_vault=False,
    without_tui=False,
    without_studio=False,
    force=False,
):
    if force and check:
        raise UpdateError("--check and --force cannot be combined.")
    _validate_feature_requests(
        with_vault=with_vault,
        with_tui=with_tui,
        with_studio=with_studio,
        without_vault=without_vault,
        without_tui=without_tui,
        without_studio=without_studio,
    )
    managed = package_managed(root)
    if managed and editable_source_root() == Path(root).resolve():
        raise UpdateError(package_upgrade_message(root))
    if not _regular_user():
        raise UpdateError(
            "Run oc-box upgrade on the host as your regular user, without sudo."
        )
    if managed:
        if __package__:
            from . import package_updates
        else:
            import package_updates
        return package_updates.upgrade(
            root,
            check=check,
            channel=channel,
            with_vault=with_vault,
            with_tui=with_tui,
            **({"with_studio": True} if with_studio else {}),
            **({"without_vault": True} if without_vault else {}),
            **({"without_tui": True} if without_tui else {}),
            **({"without_studio": True} if without_studio else {}),
            **({"force": True} if force else {}),
        )
    if check:
        return _github_upgrade(
            root,
            check=True,
            channel=channel,
            with_vault=with_vault,
            with_tui=with_tui,
            with_studio=with_studio,
            without_vault=without_vault,
            without_tui=without_tui,
            without_studio=without_studio,
        )
    try:
        dependencies.require("github-upgrade")
    except dependencies.DependencyError as exc:
        raise UpdateError(str(exc)) from exc
    target = Path.home() / ".local/share/oc-box"
    if target.is_symlink():
        raise UpdateError("The oc-box installation root must not be a symlink.")
    runtime = Path(root)
    pinned = install_ownership._runtime_home(runtime) is not None
    if force and not pinned:
        raise UpdateError(
            "Reinstall with --force from the active GitHub or Python-package launcher, not a source checkout."
        )

    def require_active():
        try:
            install_ownership.verify_active_launcher(Path.home(), runtime)
        except install_ownership.OwnershipError as exc:
            raise UpdateError(str(exc)) from None

    if pinned:
        require_active()  # Never create a missing root/lock from a retired release.
    else:
        target.mkdir(parents=True, exist_ok=True)
    with open(target / install_ownership.UPGRADE_LOCK, "a+", opener=_lock_file) as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise UpdateError(
                "Another oc-box upgrade is in progress; retry later."
            ) from exc
        if pinned:
            require_active()
        return _github_upgrade(
            root,
            channel=channel,
            with_vault=with_vault,
            with_tui=with_tui,
            with_studio=with_studio,
            without_vault=without_vault,
            without_tui=without_tui,
            without_studio=without_studio,
            **({"force": True} if force else {}),
        )


def _github_upgrade(
    root,
    *,
    check=False,
    channel=None,
    with_vault=False,
    with_tui=False,
    with_studio=False,
    without_vault=False,
    without_tui=False,
    without_studio=False,
    expected_active=None,
    force=False,
):
    _validate_feature_requests(
        with_vault=with_vault,
        with_tui=with_tui,
        with_studio=with_studio,
        without_vault=without_vault,
        without_tui=without_tui,
        without_studio=without_studio,
    )
    previous_channel = selected_channel()
    chosen = selected_channel(channel)
    # Validate settings before network or installation, including --check.
    requested = channel is not None
    switching = requested and (chosen == "stable" or chosen != previous_channel)
    if expected_active is None:
        current = current_install(root)
    else:
        source_pin = install_ownership.inspect_active_installation(Path.home(), root)
        if source_pin.token != expected_active:
            raise install_ownership.OwnershipError("The source activation changed.")
        current = source_pin.build
    requested_features = {
        name
        for name, enabled in (
            ("vault", with_vault),
            ("tui", with_tui),
            ("studio", with_studio),
        )
        if enabled
    }
    requested_removals = {
        name
        for name, enabled in (
            ("vault", without_vault),
            ("tui", without_tui),
            ("studio", without_studio),
        )
        if enabled
    }
    requested_changes = requested_features | requested_removals
    if requested_features:
        print(
            "Requested optional support: " + ", ".join(sorted(requested_features)),
            flush=True,
        )
    if requested_removals:
        print(
            "Requested optional support removal: "
            + ", ".join(sorted(requested_removals)),
            flush=True,
        )
    try:
        dependencies.require("github-upgrade")
    except dependencies.DependencyError as exc:
        raise UpdateError(str(exc)) from exc
    print("Installed oc-box: " + current["version"], flush=True)
    releases = available_releases()
    if releases.get("devel_check_failed"):
        print("Warning: development availability could not be checked.", flush=True)
    release = releases[chosen]
    if release is None:
        raise UpdateError(
            f"No published {chosen} release is available; installation retained."
        )
    desired = release["version"]
    print(
        f"Selected {chosen} release: {desired}" + (" (check only)." if check else "."),
        flush=True,
    )
    if chosen == "stable" and releases["devel"] is not None:
        newer = releases["devel"]["version"]
        if parse_version(newer) > max(
            parse_version(desired), parse_version(current["version"])
        ):
            print(
                f"Development release {newer} is available. Run 'oc-box upgrade --devel' to switch."
            )
    older = parse_version(desired) < parse_version(current["version"])
    if older and not switching:
        print(
            "Installed build is ahead of the published release; leaving it installed. Use an explicit channel selector to switch."
        )
        return None
    if older:
        print(
            "Channel switch will downgrade the launcher; workspace data is not rolled back.",
            flush=True,
        )
    with tempfile.TemporaryDirectory(prefix="oc-box-upgrade-") as temporary:
        work = Path(temporary)
        tag_ref = "refs/tags/" + release["tag"]
        remote = git(
            ["ls-remote", "--exit-code", UPSTREAM, tag_ref, tag_ref + "^{}"],
            work,
            timeout=15,
        )
        commit = resolve_tag(remote, tag_ref)
        current_root = (
            root
            if expected_active is not None
            else (Path.home() / ".local/share/oc-box/current").resolve()
        )
        same_commit = current.get("commit") == commit and not current.get("dirty")
        missing_features = {
            name
            for name in requested_features
            if not _feature_present(current_root, name)
        }
        removing_features = {
            name for name in requested_removals if _feature_present(current_root, name)
        }
        if same_commit:
            if current["version"].split("+", 1)[0] != desired:
                raise UpdateError("Installed commit has a different release identity.")
            if (
                not missing_features
                and not removing_features
                and not force
                and (
                    not requested_removals
                    or _local_supports_removal(current_root, requested_removals)
                )
            ):
                if not check:
                    if requested_changes:
                        features = optional_features(current_root)
                        for name in requested_features:
                            features[name] = True
                        for name in requested_removals:
                            features[name] = False
                        _save_feature_preferences(
                            Path.home() / ".local/share/oc-box",
                            _persisted_features(features, current_root),
                        )
                    if requested:
                        remember_channel(chosen)
                print("oc-box is up to date.")
                return None
        if same_commit and force:
            action = "Reinstalling verified release "
        elif same_commit and (
            (missing_features and removing_features)
            or (requested_features and requested_removals)
        ):
            action = "Updating optional support on release "
        elif same_commit and (removing_features or requested_removals):
            action = "Removing optional support from release "
        elif same_commit:
            action = "Adding optional support to release "
        else:
            action = "GitHub has a different release at "
        print(
            action
            + commit[:12]
            + (" (check only)." if check else "; downloading full source history."),
            flush=True,
        )
        # A feature-aware preview verifies the target installer's capabilities,
        # using only temporary source files; it never creates installation locks
        # or saves a channel/feature preference.
        if check and not requested_changes:
            return None
        branch = {"stable": "master", "devel": "devel"}[chosen]
        source = work / "source"
        git(
            [
                "clone",
                "--quiet",
                "--no-checkout",
                "--single-branch",
                "--branch",
                branch,
                UPSTREAM,
                str(source),
            ],
            work,
            timeout=180,
        )
        git(
            ["-C", str(source), "checkout", "--quiet", "--detach", commit],
            work,
            timeout=30,
        )
        verified_commit = git(["-C", str(source), "rev-parse", "HEAD"], work)
        try:
            count = int(git(["-C", str(source), "rev-list", "--count", "HEAD"], work))
        except ValueError as exc:
            raise UpdateError(
                "Downloaded history has an invalid commit count; existing installation retained."
            ) from exc
        dirty = git(
            ["-C", str(source), "status", "--porcelain", "--untracked-files=no"], work
        )
        if verified_commit != commit or dirty or count < 1:
            raise UpdateError(
                "Downloaded source identity could not be verified; existing installation retained."
            )
        if (
            not switching
            and current.get("commit_count") is not None
            and current["commit_count"] > count
        ):
            print(
                "Installed build is ahead of the published release; leaving it installed."
            )
            return None
        # A tag is not proof of channel lineage. Frozen ancestors of the fixed
        # channel branch are accepted, but arbitrary release targets are not.
        git(
            [
                "-C",
                str(source),
                "merge-base",
                "--is-ancestor",
                commit,
                "refs/remotes/origin/" + branch,
            ],
            work,
        )
        verify_release_source(source, count, desired, chosen)
        features = optional_features(current_root)
        for name in requested_features:
            features[name] = True
        for name in requested_removals:
            features[name] = False
        supported = installer_options(source)
        if (
            expected_active is not None
            and "--expect-active-installation" not in supported
        ):
            raise UpdateError(
                "The target does not support a verified automatic handoff. Use an explicit upgrade."
            )
        source_has_studio = _studio_present(source / "src/oc_box") or _studio_present(
            source
        )
        unavailable = {
            name
            for name in requested_features
            if "--with-" + name not in supported
            and not (name == "studio" and source_has_studio)
        }
        if unavailable:
            raise UpdateError(
                "The selected release does not support requested optional "
                + ", ".join(sorted(unavailable))
                + " support; existing installation retained. Choose a supporting channel."
            )
        unavailable_removals = {
            name for name in requested_removals if "--no-" + name not in supported
        }
        if unavailable_removals:
            raise UpdateError(
                "The selected release does not support removing optional "
                + ", ".join(sorted(unavailable_removals))
                + " support; existing installation retained. Choose a supporting channel."
            )
        if features["vault"] is True and "--with-vault" not in supported:
            raise UpdateError(
                "The target release cannot preserve optional vault support; "
                "existing installation retained."
            )
        if features["studio"] is False and "--no-studio" not in supported:
            raise UpdateError(
                "The target release cannot preserve the optional studio opt-out; "
                "existing installation retained. Pass --studio if you want to switch "
                "to a release that includes Studio."
            )
        extra = []
        for name in OPTIONAL_FEATURES:
            state = features[name]
            if state is True and "--with-" + name in supported:
                extra.append("--with-" + name)
            elif state is False and "--no-" + name in supported:
                extra.append("--no-" + name)
        if check:
            if requested_features:
                print(
                    "Optional support available: "
                    + ", ".join(sorted(requested_features))
                    + " (check only)."
                )
            if requested_removals:
                print(
                    "Optional support removal available: "
                    + ", ".join(sorted(requested_removals))
                    + " (check only)."
                )
            return None
        # Version series/baselines belong to the downloaded release, not to
        # this older updater. Its installer embeds the exact source identity.
        print("Installing verified source " + commit[:12], flush=True)
        # A future version may add installed modules; use that version's staged
        # installer. This trusts the published source, but never project hooks,
        # Git credential/config overrides, or inherited provider credentials.
        environment = public_git_env(work)
        environment["HOME"] = str(Path.home())
        # This is a selector, not host configuration contents or credentials.
        if "XDG_CONFIG_HOME" in os.environ:
            environment["XDG_CONFIG_HOME"] = os.environ["XDG_CONFIG_HOME"]
        else:
            environment.pop("XDG_CONFIG_HOME", None)
        bound = (
            ["--expect-active-installation", expected_active]
            if expected_active is not None
            else []
        )
        internal = ["--skip-feature-save"] if "--skip-feature-save" in supported else []
        try:
            subprocess.run(
                [
                    sys.executable,
                    *host_environment.ISOLATED,
                    str(source / "install.py"),
                    *extra,
                    *internal,
                    *bound,
                ],
                cwd=work,
                env=environment,
                check=True,
                timeout=480,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise UpdateError(
                "Installing the downloaded version failed; check the retained installation before retrying."
            ) from exc
        target = Path.home() / ".local/share/oc-box"
        if expected_active is None:
            actual = get_version_info(target)
        else:
            installed_root = install_ownership.active_release_path(Path.home())
            actual = install_ownership.inspect_active_installation(
                Path.home(), installed_root
            ).build
        if (
            actual.get("commit") != commit
            or actual.get("dirty")
            or actual["version"].split("+", 1)[0] != desired
        ):
            raise UpdateError("Installed version does not match the downloaded commit.")
        if expected_active is None:
            installed_root = (target / "current").resolve(strict=True)
        if force and installed_root == current_root:
            raise UpdateError(
                "The installer did not activate a new release directory. "
                "Channel and feature preferences were not saved."
            )
        if any(
            not (
                installed_root / (option.removeprefix("--with-") + "-support.json")
            ).is_file()
            for option in extra
            if option.startswith("--with-")
        ) or (
            "studio" in requested_features
            and not _feature_present(installed_root, "studio")
        ):
            raise UpdateError(
                "Installed release is missing optional support; inspect the installation "
                "before retrying. Feature/channel preferences were not saved."
            )
        removed_expected = {
            option.removeprefix("--no-")
            for option in extra
            if option.startswith("--no-")
        } | requested_removals
        if any(_feature_present(installed_root, name) for name in removed_expected):
            raise UpdateError(
                "Installed release still contains removed optional support; inspect the "
                "installation before retrying. Feature/channel preferences were not saved."
            )
        persisted = _persisted_features(features, installed_root)
        try:
            _save_feature_preferences(target, persisted)
            remember_channel(chosen)
        except (OSError, UpdateError) as exc:
            raise UpdateError(
                "Release installed, but the channel preference could not be saved; retry with the explicit channel selector."
            ) from exc
        print("Installed oc-box: " + actual["version"], flush=True)
        if "vault" in requested_removals:
            print(
                "Note: optional vault runtime was removed from this release; any existing encrypted host vault file was kept untouched.",
                flush=True,
            )
        if "studio" in requested_removals:
            print(
                "Note: optional Studio web interface was removed from this release; workspaces, history, and any local Studio CA were kept untouched (use 'oc-box web --ssl-remove-ca' to remove a persistent local CA).",
                flush=True,
            )
        return installed_root


def resolve_tag(remote, ref):
    refs = {}
    for line in remote.splitlines():
        match = re.fullmatch(
            r"([0-9a-f]{40})\s+(" + re.escape(ref) + r"(?:\^\{\})?)", line
        )
        if not match or match[2] in refs:
            raise UpdateError(
                "Unexpected GitHub tag response; existing installation retained."
            )
        refs[match[2]] = match[1]
    if ref not in refs:
        raise UpdateError(
            "Unexpected GitHub tag response; existing installation retained."
        )
    return refs.get(ref + "^{}", refs[ref])


def installer_options(source):
    installer = source / "src/oc_box/install.py"
    if not installer.exists():
        installer = source / "install.py"
    try:
        if installer.is_symlink() or not installer.is_file():
            raise OSError()
        raw = installer.read_bytes()
        if len(raw) > _MAX_INSTALLER_BYTES:
            raise OSError()
        return {
            node.value
            for node in ast.walk(ast.parse(raw.decode("utf-8")))
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
        }
    except (OSError, SyntaxError, UnicodeDecodeError) as exc:
        raise UpdateError("Cannot validate downloaded installer capabilities.") from exc


def verify_release_source(source, count, desired, channel):
    """Read literal version policy without executing downloaded Python."""
    path = source / "src/oc_box/version_info.py"
    if not path.is_file():
        path = source / "version_info.py"
    try:
        assignments = {}
        for node in ast.parse(path.read_text()).body:
            if (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
            ):
                name = node.targets[0].id
                if name in (
                    "VERSION_SERIES",
                    "VERSION_BASE_COMMIT_COUNT",
                    "RELEASE_CHANNEL",
                ):
                    assignments[name] = ast.literal_eval(node.value)
        series = assignments["VERSION_SERIES"]
        baseline = assignments["VERSION_BASE_COMMIT_COUNT"]
        # A channel switch must not install a pre-bridge updater which forgets
        # the saved channel and no longer understands --stable/--devel.
        source_channel = assignments["RELEASE_CHANNEL"]
        if (
            not isinstance(series, str)
            or type(baseline) is not int
            or baseline < 0
            or count < baseline
        ):
            raise ValueError()
        expected = f"{series}.{count - baseline}" + (
            ".dev0" if source_channel == "devel" else ""
        )
        if (
            source_channel != channel
            or expected != desired
            or version_channel(desired) != channel
        ):
            raise ValueError()
    except (OSError, ValueError, SyntaxError, KeyError) as exc:
        raise UpdateError(
            "Downloaded version/channel does not match the published release; installation retained."
        ) from exc


def optional_features(current_root):
    saved, _ = _read_saved_features(Path.home() / ".local/share/oc-box")
    result = {}
    for feature in OPTIONAL_FEATURES:
        if _feature_present(current_root, feature):
            result[feature] = True
        elif saved.get(feature) is True:
            result[feature] = True
        elif saved.get(feature + "_opt_out") is True and saved.get(feature) is False:
            result[feature] = False
        else:
            result[feature] = None
    return result


def update_settings(enabled):
    mutate_settings(lambda settings: settings.update(auto_update=enabled))
    print(
        "Automatic updates "
        + ("enabled for normal launches." if enabled else "disabled.")
    )


def _lock_activation(stack, directory, name, mount):
    owner = install_ownership
    info = owner._lock_info(directory, name, mount)
    fd = stack.enter_context(owner._open_lock(directory, name, mount, info))
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if owner._stamp(owner._lock_info(directory, name, mount)) != owner._stamp(info):
        raise owner.OwnershipError("The activation lock changed.")
    return owner._stamp(info)


def _start_updated(release, arguments, use_stamp):
    owner = install_ownership
    with owner.installed_runtime_use(release):
        lease = owner._runtime_lease
        if lease is None or lease.release != release or lease.stamp != use_stamp:
            raise owner.OwnershipError("The updated release use lock changed.")
        env = {
            **os.environ,
            "OC_BOX_UPDATE_CHECKED": "1",
            owner.HANDOFF_FD: f"{os.getpid()}:{lease.fd}",
        }
        # The upgrade and installation lock fds remain CLOEXEC. The target's
        # shared use fd survives the same exec and is adopted by that process.
        os.set_inheritable(lease.fd, True)
        try:
            os.execve(
                sys.executable,
                [
                    sys.executable,
                    *host_environment.ISOLATED,
                    str(release / "oc_box.py"),
                    *arguments,
                ],
                env,
            )
        finally:
            os.set_inheritable(lease.fd, False)


def _regular_user():
    return os.geteuid() != 0


def automatic_upgrade(root, *, launch_args=None):
    owner = install_ownership
    root = Path(root)
    home = Path.home()
    if (
        not _regular_user()
        or os.environ.get("OC_BOX_UPDATE_CHECKED") == "1"
        or owner._runtime_home(root) != home
        or package_managed(root)
        or (root / ".git").exists()
    ):
        return None
    raw = os.environ.get("XDG_CONFIG_HOME", "")
    base = Path(raw) if os.path.isabs(raw) else home / ".config"
    try:
        settings = json.loads((base / "oc-box/config.json").read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(settings, dict) or settings.get("auto_update") is not True:
        return None
    updated = None
    try:
        with ExitStack() as stack:
            directory = stack.enter_context(owner._home(home))
            mount = owner._mount(directory)
            for name in owner.layout.INSTALL_PATH.parts:
                directory = stack.enter_context(
                    owner._directory(directory, name, mount)
                )
            upgrade = _lock_activation(stack, directory, owner.UPGRADE_LOCK, mount)
            with ExitStack() as install:
                lock = _lock_activation(
                    install, directory, owner.layout.INSTALL_LOCK, mount
                )
                active = owner.inspect_active_installation(home, root)
                if (active.upgrade_lock, active.install_lock) != (upgrade, lock):
                    raise owner.OwnershipError("The active installation locks changed.")
            # The installer child must check this token under its own install
            # lock. A direct installer may otherwise switch current during fetch.
            updated = _github_upgrade(root, expected_active=active.token)
            if updated is not None and launch_args is not None:
                lock = _lock_activation(
                    stack, directory, owner.layout.INSTALL_LOCK, mount
                )
                target = owner.inspect_active_installation(home, updated)
                if (target.upgrade_lock, target.install_lock) != (upgrade, lock):
                    raise owner.OwnershipError(
                        "The updated installation locks changed."
                    )
                _start_updated(updated, launch_args, target.use_lock)
    except (FileNotFoundError, BlockingIOError):
        if updated is not None:
            raise UpdateError(
                "The installed update could not be handed off. Restart using the active launcher."
            ) from None
        # No missing lock/root is created, and a busy installer is not waited on.
        return None
    except owner.ReactivatedError:
        command, channel, replaced = reinstall_advice(root)
        note = (
            f" (this also switches your update channel from {replaced} to {channel})"
            if replaced
            else ""
        )
        raise UpdateError(
            f"Automatic updates are paused: {REACTIVATED}. "
            f"Run '{command}' to resume them{note}."
        ) from None
    except owner.OwnershipError:
        raise UpdateError(
            "Automatic update could not verify the active installation or handoff. "
            "Use the active launcher to run 'oc-box upgrade --force', or rerun the verified GitHub installer."
        ) from None
    return None

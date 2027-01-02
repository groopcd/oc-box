"""Isolated native runtime preflight and durable workspace admission."""

from __future__ import annotations

import argparse
import contextlib
from contextvars import ContextVar
from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import Callable

if __package__:
    from . import (
        entrypoint_migration,
        guarded_devices,
        history_recovery,
        host_file_open_policy,
        lifecycle_output,
        native_preflight,
        native_runtime_guard,
        runtime_slot,
    )
    from . import (
        opencode_compat,
        startup_output,
        web_studio_compat,
        workspace_control,
        workspace_identity,
    )
else:
    import entrypoint_migration
    import guarded_devices
    import history_recovery
    import host_file_open_policy
    import lifecycle_output
    import native_preflight
    import native_runtime_guard
    import runtime_slot
    import opencode_compat
    import startup_output
    import web_studio_compat
    import workspace_control
    import workspace_identity


_ACTIVE = ContextVar("oc_box_runtime_safeguard", default=None)
_RELEASE = re.compile(r"2\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\Z")
_HASH = re.compile(r"[0-9a-f]{64}\Z")
PREFIX = "/opt/oc-box/runtime"
SYSTEM_HELPER = ("/usr/bin/python3", "-I", "-S", "-B")
_PASSIVE_MOUNT_PROBE = (
    'for directory; do test -d "$directory" && test -r "$directory" '
    '&& test -w "$directory" && /bin/ls -A "$directory" >/dev/null '
    "|| exit 1; done"
)
_SLOT_MOUNT_PROBE = (
    "import os,stat,sys;"
    "p=sys.argv[1];"
    "assert p.startswith('/') and os.path.normpath(p)==p and p!='/';"
    "f=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW;"
    "fd=os.open('/',f)\n"
    "try:\n"
    " for c in p[1:].split('/'):\n"
    "  assert c not in ('','.','..');n=os.open(c,f,dir_fd=fd);os.close(fd);fd=n\n"
    " info=os.fstat(fd);"
    "assert stat.S_ISDIR(info.st_mode) and (os.fstatvfs(fd).f_flag & os.ST_RDONLY);"
    "os.listdir(fd)\n"
    "finally:\n"
    " os.close(fd)\n"
)
_HOST_PROBE_PATH = "/usr/local/bin:/usr/bin:/bin"
_MAX_BINARY = 512 * 1024 * 1024
_ISSUE_URL = "https://github.com/groopcd/oc-box/issues/new"
_INCOMPATIBLE = {
    "build-plugin": "build-plugin-failed",
}

# npm rejects loading the same path for both config roles, even when it is
# /dev/null. Use a fresh private HOME/user config and an independent global
# config path, and never expand project or workspace .npmrc values here.
# System Node distributions may install under /usr/local/bin; neither
# lookup nor npm's interpreter should search the writable runtime prefix.
_INSTALL_SOURCE = """
import os, subprocess, sys, tempfile
with tempfile.TemporaryDirectory(prefix="oc-box-native-install-") as home:
    env = {"HOME": home, "PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8"}
    options = [
        "npm", "install", "--global", "--force", "--ignore-scripts", "--prefix", sys.argv[1],
        "--no-audit", "--no-fund", "--userconfig=" + home + "/user.npmrc",
        "--globalconfig=/dev/null", "--git=/bin/false", "--registry=https://registry.npmjs.org",
        "@opencode/cli@" + sys.argv[2],
    ]
    result = subprocess.run(options, cwd="/", env=env, stdin=subprocess.DEVNULL)
    raise SystemExit(result.returncode)
"""


def release_key(version):
    match = _RELEASE.fullmatch(version) if isinstance(version, str) else None
    return tuple(map(int, match.groups())) if match else None


def cli(box, arguments):
    parser = argparse.ArgumentParser(
        prog="oc-box runtime-check",
        description="Probe an exact OpenCode 2.x release in a disposable container.",
        epilog="Requires local rootless Podman and public package access. No workspace or host OpenCode store is opened.",
    )
    parser.add_argument(
        "version", metavar="VERSION", help="exact stable release, e.g. 2.4.0"
    )
    args = parser.parse_args(arguments)
    if release_key(args.version) is None:
        parser.error("VERSION must be an exact stable 2.x.y release.")
    opencode_compat.require_runtime_release(args.version)
    with startup_output.invocation(), lifecycle_output.invocation("runtime-check"):
        preflight(box, args.version, native_preflight.check_release)
    return 0


def preflight(box, version, check, *, expected=None):
    with lifecycle_output.preparation(
        "native-preflight",
        quiet=True,
        metrics=native_preflight.version_metrics(version),
    ) as report:
        try:
            with (
                box.loading_stage(
                    "Checking OpenCode in a disposable container", stage="version"
                )
                if lifecycle_output.concise()
                else contextlib.nullcontext()
            ):
                digest = check(box, version)
                if (
                    not isinstance(digest, str)
                    or not _HASH.fullmatch(digest)
                    or (expected is not None and digest != expected)
                ):
                    raise native_preflight.Refusal("artifact")
        except native_preflight.Refusal as exc:
            category = exc.category
            if category in _INCOMPATIBLE and (
                not getattr(exc, "proof", None)
                or (expected is not None and exc.proof != expected)
            ):
                category = "artifact"
            report["reason"] = native_preflight.LOG_REASONS.get(
                category, "verification"
            )
            report["exit_code"] = exc.exit_code
            report["outcome"] = "refused" if category in _INCOMPATIBLE else "failure"
            if category != exc.category:
                raise _preflight_error(box, version, category) from None
            raise _preflight_error(box, version, category) from exc
        report["outcome"] = "success"
    startup_output.line(
        f"oc-box: OpenCode {version} passed isolated Build-plugin preflight"
        f" (details: {lifecycle_output.preparation_hint()}).",
        flush=True,
    )
    return digest


def _preflight_error(box, version, category, *, remembered=False):
    if category in _INCOMPATIBLE.values() or category in _INCOMPATIBLE:
        how = "previously refused" if remembered else "refused"
        category = _INCOMPATIBLE.get(category, category)
        return box.BoxError(
            f"OpenCode {version} is not supported by this oc-box startup probe ({how}: {category}). "
            "The previous workspace runtime was left in place; no older host executable was started. "
            f"Details: {lifecycle_output.preparation_hint()}; check for an oc-box update or report at {_ISSUE_URL}."
        )
    reference = (
        native_preflight.STAGE_IMAGES.get(os.uname().machine)
        if category == "stage-image"
        else None
    )
    hint = (
        f" Preload the pinned tool image with 'podman pull {reference}'."
        if reference
        else ""
    )
    return box.BoxError(
        f"OpenCode {version} isolated preflight did not pass ({category}). "
        "No live workspace or host OpenCode state was opened by the check. "
        f"This is not a recorded compatibility failure.{hint} Details: {lifecycle_output.preparation_hint()}."
    )


def _probe_digest(box, version):
    digest = hashlib.sha256()
    for name in ("native_preflight.py", "opencode_v2_io.py", "sync_config.py"):
        digest.update((box.PACKAGE / name).read_bytes())
    digest.update(box.container_build_plugin(version).encode("utf-8"))
    digest.update(
        json.dumps(box.container_build_config(version), sort_keys=True).encode("utf-8")
    )
    return digest.hexdigest()


def _candidate_digest(box, path, host, version, *, recheck):
    try:
        probe = _probe_digest(box, version)
        try:
            previous = native_runtime_guard.rejected(path)
            writable = True
        except (OSError, native_runtime_guard.GuardError):
            # A negative cache is not admission authority. Require fresh
            # proof, without replacing an unreadable or unsafe receipt.
            previous = None
            writable = False
            startup_output.line(
                "oc-box: A saved OpenCode compatibility refusal could not be read. "
                "Running a fresh isolated check without changing that record.",
                file=sys.stderr,
                flush=True,
            )
        if (
            not recheck
            and previous is not None
            and (previous.version, previous.host_digest, previous.probe_digest)
            == (version, host.digest, probe)
            and previous.category in _INCOMPATIBLE.values()
        ):
            with lifecycle_output.preparation(
                "native-preflight",
                quiet=True,
                metrics=native_preflight.version_metrics(version),
            ) as report:
                report.update(outcome="refused", reason=previous.category)
            raise _preflight_error(box, version, previous.category, remembered=True)
        try:
            return preflight(box, version, native_preflight.check, expected=host.digest)
        except box.BoxError as failure:
            exc = failure.__cause__
            if (
                writable
                and isinstance(exc, native_preflight.Refusal)
                and exc.category in _INCOMPATIBLE
            ):
                record = native_runtime_guard.Rejection(
                    version, host.digest, probe, _INCOMPATIBLE[exc.category]
                )
                if record != previous:
                    native_runtime_guard.publish_rejection(path, previous, record)
            raise failure from None
    except (OSError, native_runtime_guard.GuardError):
        raise box.BoxError(
            "Cannot safely read or record the OpenCode compatibility decision."
        ) from None


def studio_supervised():
    """Presence selects the private fixture lane; invalid values still refuse."""
    return native_preflight.studio_approval.FD_ENV in os.environ


def _studio_candidate_digest(box, path, host, version, review, engine, token):
    def still_accepted():
        try:
            review._attempt._qualified()
            if not workspace_control.unchanged(path, token):
                raise entrypoint_migration.Unverified()
        except (OSError, ValueError, box.BoxError, workspace_control.ControlError):
            raise native_preflight.Refusal("studio-stage-admission") from None

    def check(box, version):
        still_accepted()
        digest = native_preflight._check_studio_approval(
            box,
            version,
            deadline_ns=int(
                review._attempt.deadline * native_preflight.studio_approval.SECOND
            ),
            review=review,
            engine=engine,
            still_accepted=still_accepted,
        )
        still_accepted()
        return digest

    return preflight(box, version, check, expected=host.digest)


def _official_digest(box, version, expected):
    """Verify the public CLI package before any new protected floor is written."""
    error = (
        f"Cannot verify the host OpenCode {version} against the official package. "
        "The existing protected runtime was not changed. Check registry access "
        "and use the official native executable."
    )
    try:
        with (
            box.loading_stage("Verifying OpenCode package", stage="version")
            if lifecycle_output.concise()
            else contextlib.nullcontext()
        ):
            result = box.run(
                [*SYSTEM_HELPER, "-c", native_preflight.ARTIFACT_SOURCE, version],
                cwd="/",
                env={"PATH": _HOST_PROBE_PATH, "LANG": "C.UTF-8"},
                stdin=subprocess.DEVNULL,
                timeout=120,
                capture=True,
                private=True,
                check=False,
            )
            if result.returncode != 0 or result.stdout != expected + "\n":
                raise ValueError
    except (OSError, ValueError, box.BoxError):
        raise box.BoxError(error) from None
    return expected


def _signature(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


@dataclass(frozen=True)
class HostBinary:
    fd: int
    identity: tuple
    digest: str

    def command(self, box):
        if _signature(os.fstat(self.fd)) != self.identity:
            raise box.BoxError(
                "The pinned host OpenCode changed; guarded launch refused."
            )
        return f"/proc/{os.getpid()}/fd/{self.fd}"


@contextlib.contextmanager
def pinned_host(box):
    """Keep the selected real ELF, not a mutable PATH shim, for this invocation."""
    fd = None
    shared = False
    try:
        found = shutil.which("opencode")
        if found is None:
            raise ValueError
        path = Path(found).resolve(strict=True)
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        info = os.fstat(fd)
        identity = _signature(info)
        shared = host_file_open_policy.writable_by_others(info, fd)
        if (
            shared
            or not stat.S_ISREG(info.st_mode)
            or info.st_mode & (stat.S_ISUID | stat.S_ISGID)
            or not info.st_mode & 0o111
            or not 1 <= info.st_size <= _MAX_BINARY
            or os.pread(fd, 4, 0) != b"\x7fELF"
        ):
            raise ValueError
        digest = hashlib.sha256()
        offset = 0
        while offset < info.st_size:
            chunk = os.pread(fd, min(1024 * 1024, info.st_size - offset), offset)
            if not chunk:
                raise ValueError
            offset += len(chunk)
            digest.update(chunk)
        if _signature(os.fstat(fd)) != identity:
            raise ValueError
    except (OSError, RuntimeError, ValueError):
        if fd is not None:
            os.close(fd)
        if shared:
            raise box.BoxError(
                "Others can write to the host OpenCode program. If that is not "
                'intended, run: chmod go-w "$(readlink -f "$(command -v opencode)")"'
            ) from None
        raise box.BoxError(
            "Cannot pin the host OpenCode native executable for guarded startup. "
            "Use the official executable rather than a shell or package-manager shim."
        ) from None
    try:
        yield HostBinary(fd, identity, digest.hexdigest())
    finally:
        os.close(fd)


def read_version(box, executable, *, path=_HOST_PROBE_PATH):
    # Even release discovery uses scratch HOME/config and never consults the
    # native host shared service or the live working tree.
    try:
        with tempfile.TemporaryDirectory(prefix="oc-box-version-") as home:
            result = box.run(
                [executable, "--version"],
                cwd=home,
                capture=True,
                private=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
                env={
                    "HOME": home,
                    "XDG_DATA_HOME": home + "/data",
                    "XDG_CONFIG_HOME": home + "/config",
                    "XDG_STATE_HOME": home + "/state",
                    "XDG_CACHE_HOME": home + "/cache",
                    "XDG_RUNTIME_DIR": home,
                    "PATH": path,
                    "OPENCODE_TEST_HOME": home,
                    "OPENCODE_DISABLE_AUTOUPDATE": "1",
                    "OPENCODE_DISABLE_MODELS_FETCH": "1",
                },
            )
        return opencode_compat.version(result.stdout)
    except (box.BoxError, OSError, UnicodeError, ValueError):
        raise box.BoxError("Cannot verify the pinned host OpenCode version.") from None


def _host_release(box, binary):
    return read_version(box, binary.command(box))


def guard_stamp(box, path):
    """Observe the guard entry without following a link or reading its record."""
    # Do not impose the new sidecar schema on ordinary legacy workspaces.
    # lstat also detects a dangling link; it is not an absent preference.
    try:
        return _signature(path.with_name("native-runtime-guard.json").lstat())
    except FileNotFoundError:
        return None
    except OSError:
        raise box.BoxError("Cannot safely inspect the native runtime guard.") from None


def load(box, path):
    if guard_stamp(box, path) is None:
        return None
    try:
        return native_runtime_guard.load(path)
    except native_runtime_guard.GuardError as exc:
        raise box.BoxError(str(exc)) from None


def _inspect(
    box,
    path,
    data,
    *,
    running,
    attach_only=False,
    engine_env=None,
    home_review=None,
    layout=None,
):
    """Keep the guarded operation on the same passive, ordinary resources."""
    check = "project-identity"
    try:
        if attach_only and running is not True:
            raise ValueError
        if layout == native_runtime_guard.LEGACY_LAYOUT and data.get("slot_volume"):
            raise ValueError
        slotted = (
            bool(data.get("slot_volume")) or layout == native_runtime_guard.SLOT_LAYOUT
        )
        expected_slot = runtime_slot.slot_volume_name(data["id"]) if slotted else None
        if slotted and data.get("slot_volume") not in (None, expected_slot):
            raise ValueError
        project = box.validate_project(Path(data["project"]))
        current_path, _ = box.find_workspace(project)
        if current_path != path or not workspace_identity.same_project(data, project):
            raise ValueError
        saved = guarded_devices.paths(data)
        if saved and engine_env is None:
            engine_env = entrypoint_migration.engine_environment(box)
        options = {"env": engine_env} if engine_env is not None else {}
        staged = entrypoint_migration.RETIRE in data
        prefix = (
            ("--remote=false",)
            if staged
            or saved
            or engine_env is not None
            or home_review is not None
            or reviewed_engine() is not None
            else ()
        )
        check = "container-inspection"
        info = box.inspect_owned(
            data,
            **({"local_only": True} if prefix else {}),
            **({"private": True, "timeout": 12} if home_review is not None else {}),
            **options,
        )
        if not isinstance(info, dict) or not _HASH.fullmatch(info["Id"]):
            raise ValueError
        check = "container-state"
        state_ok = (
            history_recovery.verified_container_state(info, running=running)
            and info["State"].get("Dead", False) is False
        )
        fresh_slot = (
            not running
            and slotted
            and data.get("ready") is False
            and entrypoint_migration._stopped(info, ("created", "configured"))
        )
        if not state_ok and not (
            (not running and entrypoint_migration.fresh_replacement(data, info))
            or fresh_slot
        ):
            raise ValueError
        if staged and running and not entrypoint_migration.running_replacement(info):
            raise ValueError
        if home_review is not None and not entrypoint_migration._stopped(
            info, ("exited", "stopped")
        ):
            raise ValueError
        check = "container-mounts"
        if len(info["Mounts"]) != (3 if slotted else 2):
            raise ValueError
        if entrypoint_migration.RECEIPT in data:
            check = "conversion-receipt"
            if not entrypoint_migration.replacement_matches(
                data, info
            ) or not entrypoint_migration.no_copy_binding(data, info):
                raise ValueError
        devices = (
            guarded_devices.verify(
                box,
                data,
                info,
                engine_env,
                fresh=staged and entrypoint_migration.fresh_replacement(data, info),
            )
            if saved
            else ()
        )
        validate_mounts = (
            history_recovery.live_attachment_mounts
            if attach_only
            else history_recovery.passive_workspace_mounts
        )
        check = "passive-container"
        mount_data = (
            {**data, "slot_volume": expected_slot}
            if slotted and not data.get("slot_volume")
            else data
        )
        signature = validate_mounts(box, mount_data, info)
        check = "private-volume"
        volumes = json.loads(
            box.podman(
                *prefix,
                "volume",
                "inspect",
                data["home_volume"],
                capture=True,
                timeout=15,
                **options,
            ).stdout
        )
        if (
            not isinstance(volumes, list)
            or len(volumes) != 1
            or volumes[0]["Name"] != data["home_volume"]
            or volumes[0]["Driver"] != "local"
            or volumes[0].get("Options")
            or volumes[0]["Labels"].get(box.LABEL) != data["id"]
            or volumes[0]["Mountpoint"] != signature[2]
        ):
            raise ValueError
        if slotted:
            check = "slot-volume"
            slot_volumes = json.loads(
                box.podman(
                    *prefix,
                    "volume",
                    "inspect",
                    expected_slot,
                    capture=True,
                    timeout=15,
                    **options,
                ).stdout
            )
            if (
                not isinstance(slot_volumes, list)
                or len(slot_volumes) != 1
                or len(signature) != 6
                or not runtime_slot.is_valid_slot_volume_info(
                    slot_volumes[0],
                    box,
                    data["id"],
                    expected_slot,
                    mountpoint=signature[4],
                )
            ):
                raise ValueError
        if entrypoint_migration.RECEIPT in data:
            check = "conversion-home-state"
            if not entrypoint_migration.initialized_volume(volumes[0]):
                raise ValueError
            check = "conversion-home-identity"
            if home_review is not None:
                # This observation is for the explicit, non-launching repair.
                # It is never a substitute for admission's recorded identity.
                identity, stable = workspace_identity.snapshot(signature[2])
                if (
                    stable is None
                    or identity[1] != data[entrypoint_migration.RECEIPT]["volume"][1]
                ):
                    raise ValueError
                home_review.append((identity, stable))
            elif not entrypoint_migration.volume_matches(data, signature[2]):
                raise ValueError
        return (info["Id"], signature, devices) if devices else (info["Id"], signature)
    except guarded_devices.DeviceError as exc:
        raise box.BoxError(str(exc)) from None
    except (
        OSError,
        AttributeError,
        IndexError,
        KeyError,
        TypeError,
        ValueError,
        box.BoxError,
    ) as exc:
        if (
            isinstance(exc, history_recovery.RecoveryError)
            and exc.reason == "startup-path-unverified"
        ):
            error = box.BoxError(
                "Guarded startup refused this older container's PATH-dependent entrypoint. "
                "The existing container and data are retained; do not reset or downgrade to bypass the safeguard."
            )
            error.legacy_entrypoint = info["Id"]
            raise error from None
        mode = "running" if running else "stopped"
        if isinstance(exc, history_recovery.RecoveryError) and exc.reason == "mounts":
            check = "container-mounts"
        guidance = (
            " If the original private home is still in place, review "
            "'oc-box repair --workspace WORKSPACE_ID --private-home'."
            if check == "conversion-home-identity"
            and entrypoint_migration.HOME_IDENTITY not in data
            and not entrypoint_migration.in_progress(data)
            and home_review is None
            else ""
        )
        raise box.BoxError(
            f"Cannot verify the same {mode} workspace and private home for the "
            f"runtime safeguard ({check}). No alternate resources were admitted.{guidance}"
        ) from None


def repair_private_home(box, path, data):
    """Review an old converted-home receipt without reopening native state."""
    if __package__:
        from . import uninstall_tty
    else:
        import uninstall_tty

    migration = entrypoint_migration
    record = load(box, path)
    ident = data.get("id")
    if (
        not isinstance(ident, str)
        or not re.fullmatch(r"[a-f0-9]{32}", ident)
        or data.get("container") != "oc-box-" + ident
        or data.get("home_volume") != "oc-box-home-" + ident
        or record is None
        or not record.ready
        or data.get("ready") is not True
        or record.volume != data.get("home_volume")
        or migration.RECEIPT not in data
        or migration.HOME_IDENTITY in data
        or migration.in_progress(data)
        or migration.needs_bootstrap(data)
        or data.get("restore_incomplete")
    ):
        raise box.BoxError(
            "Private-home repair requires a completed guarded conversion with an "
            "older receipt and no existing persistent home identity."
        )
    env = migration.engine_environment(box)
    migration.require_local_engine(box, env)

    def observe():
        home = []
        resources = _inspect(
            box, path, data, running=False, engine_env=env, home_review=home
        )
        if len(home) != 1 or resources[0] != record.container:
            raise box.BoxError(
                "The original converted container could not be verified."
            )
        users = box.podman(
            "--remote=false",
            "ps",
            "--all",
            "--no-trunc",
            "--filter",
            "volume=" + record.volume,
            "--format",
            "{{.ID}}",
            capture=True,
            private=True,
            timeout=15,
            env=env,
        ).stdout.split()
        if users != [record.container]:
            raise box.BoxError(
                "The original container is not the only named-volume consumer in this store."
            )
        return resources, home[0]

    try:
        token, uncertain = workspace_control.disposal_observation(path)
        if uncertain:
            raise box.BoxError(
                "The previous container transition is uncertain; no repair was attempted."
            )
        with history_recovery.budget(20):
            expected = observe()
        identity, stable = expected[1]
        phrase = "REPAIR HOME " + ident
        if not uninstall_tty.confirm_review(
            f"Record persistent identity for the private home of workspace {ident}.\n"
            f"Stopped container: {record.container}\n"
            f"Private home: {record.volume}\n"
            f"Selected mountpoint: {json.dumps(expected[0][1][2])}\n"
            "The inode number matches, but the old receipt cannot prove past identity. "
            "Confirm only if you independently know this is the original private home, "
            "not a restored or replaced volume.\n"
            "No container will start, and no files or conversations will be moved.\n"
            f"To proceed, type {phrase}",
            phrase,
        ):
            raise box.BoxError("Private-home repair was not confirmed.")
        with workspace_control.admission(path), history_recovery.budget(20):
            if (
                not workspace_control.unchanged(path, token)
                or box.read_json(path) != data
                or load(box, path) != record
                or observe() != expected
            ):
                raise box.BoxError(
                    "The verified private home changed. No repair was recorded."
                )
            repaired = {
                **data,
                migration.RECEIPT: {**data[migration.RECEIPT], "volume": identity},
                migration.HOME_IDENTITY: stable,
            }
            with workspace_control.retirement_gate(path):
                if (
                    not workspace_control.unchanged(path, token)
                    or box.read_json(path) != data
                    or load(box, path) != record
                ):
                    raise box.BoxError(
                        "The workspace or stop intent changed. No repair was recorded."
                    )
                box.atomic_json(path, repaired, durable=True)
    except (OSError, workspace_control.ControlError):
        raise box.BoxError(
            "Could not verify or record private-home repair. No container was started."
        ) from None
    print(
        "Private-home identity recorded. The guarded version and conversations are unchanged."
    )
    return 0


_SLOT_ENGINE_ERROR = (
    "Protected runtime slot staging requires the audited local Podman 6.2.0 "
    "overlay/SQLite store."
)


_REMOVAL_ENGINE_ERROR = (
    "It needs a local Podman 6.2.0 overlay/SQLite store."
)


@contextlib.contextmanager
def slot_engine(box, unsupported=_SLOT_ENGINE_ERROR):
    """Open the audited local Podman store engine with fixed, secret-free errors."""
    if __package__:
        from . import guarded_discard
    else:
        import guarded_discard
    try:
        engine = guarded_discard.Engine(box)
        entered = engine.__enter__()
    except guarded_discard.Refused as exc:
        raise box.BoxError(str(exc)) from None
    except (
        OSError,
        ValueError,
        RecursionError,
        KeyError,
        IndexError,
        TypeError,
        AttributeError,
        subprocess.SubprocessError,
    ):
        raise box.BoxError(unsupported) from None
    try:
        yield entered
    finally:
        try:
            engine.__exit__(None, None, None)
        except (
            guarded_discard.Refused,
            OSError,
            ValueError,
            RecursionError,
            KeyError,
            IndexError,
            TypeError,
            AttributeError,
            subprocess.SubprocessError,
        ):
            pass


def check_slot_engine(box):
    """Verify the audited local Podman store before creating slot resources."""
    with slot_engine(box):
        pass


def purge_blocker(box):
    """Why a guarded workspace could not be removed on this computer, or "".

    Guarded purge, discard and cleanup all need the audited Podman store, and
    the guard cannot be switched off again.
    """
    try:
        with slot_engine(box, _REMOVAL_ENGINE_ERROR):
            pass
    except box.BoxError as exc:
        return str(exc)
    return ""


@dataclass
class Admission:
    path: Path
    host: HostBinary
    previous: native_runtime_guard.Record | None
    record: native_runtime_guard.Record
    resources: tuple
    stop_token: str
    transition: bool
    launching: bool = True
    engine_env: dict | None = None
    require_current_start_token: bool = False
    owning_engine: ReviewedEngine | None = None

    def _engine_options(self):
        return {"env": self.engine_env} if self.engine_env is not None else {}

    def _unchanged(self, box):
        try:
            if not workspace_control.unchanged(self.path, self.stop_token):
                raise box.BoxError(
                    "Stop was requested during guarded preparation; no new native startup was admitted."
                )
        except workspace_control.ControlError as exc:
            raise box.BoxError(str(exc)) from None

    def require_live(self, box, data, *, running):
        layout = getattr(self.record, "layout", native_runtime_guard.LEGACY_LAYOUT)
        if (
            _inspect(
                box,
                self.path,
                data,
                running=running,
                **(
                    {"engine_env": self.engine_env}
                    if self.engine_env is not None
                    else {}
                ),
                **(
                    {"layout": layout}
                    if layout == native_runtime_guard.SLOT_LAYOUT
                    else {}
                ),
            )
            != self.resources
        ):
            raise box.BoxError(
                "Workspace resources changed during guarded preparation."
            )

    @contextlib.contextmanager
    def spawn(self, box):
        if not self.launching:
            yield
            return
        try:
            with workspace_control.admission(self.path):
                self._unchanged(box)
                yield
        except workspace_control.ControlError as exc:
            raise box.BoxError(str(exc)) from None

    def _publish(self, box, previous, record):
        try:
            native_runtime_guard.publish(self.path, previous, record)
        except native_runtime_guard.GuardError as exc:
            raise box.BoxError(str(exc)) from None

    def _begin_slot(self, box, data):
        try:
            with workspace_control.admission(self.path):
                self._unchanged(box)
                self.require_live(box, data, running=False)
                self.host.command(box)
                if not self.record.ready:
                    with slot_engine(box) as engine:
                        runtime_slot.stage_stopped_slot(
                            box,
                            self.path,
                            data,
                            self.host,
                            self.record.version,
                            engine=engine,
                            recheck_current=lambda: self.require_live(
                                box, data, running=False
                            ),
                            previous_guard=self.previous,
                            new_guard=self.record,
                            stop_token=self.stop_token,
                        )
                elif load(box, self.path) != self.record:
                    raise box.BoxError(
                        "The guarded runtime record changed before admission."
                    )
                self._unchanged(box)
        except (
            workspace_control.ControlError,
            runtime_slot.SlotError,
        ) as exc:
            raise box.BoxError(str(exc)) from None

    def begin(self, box, data):
        """Publish the may-write floor before import or any normal preparation."""
        if (
            getattr(self.record, "layout", native_runtime_guard.LEGACY_LAYOUT)
            == native_runtime_guard.SLOT_LAYOUT
        ):
            self._begin_slot(box, data)
            return
        try:
            with workspace_control.admission(self.path):
                self._unchanged(box)
                self.require_live(box, data, running=False)
                self._remember_home_identity(box, data)
                if entrypoint_migration.RETIRE in data:
                    entrypoint_migration.verify_retirement(
                        box,
                        self.path,
                        data,
                        self.stop_token,
                        self.record.container,
                        **self._engine_options(),
                    )
                self.host.command(box)
                # Retry a pending publication even when its bytes are visible:
                # the previous writer may have failed the directory fsync.
                if not self.record.ready:
                    # Admission alone does not serialize stop-token publication.
                    with workspace_control.retirement_gate(self.path):
                        self._unchanged(box)
                        self._publish(box, self.previous, self.record)
                elif load(box, self.path) != self.record:
                    raise box.BoxError(
                        "The guarded runtime record changed before admission."
                    )
                self._unchanged(box)
        except workspace_control.ControlError as exc:
            raise box.BoxError(str(exc)) from None

    def _remember_home_identity(self, box, data):
        migration = entrypoint_migration
        if (
            migration.RECEIPT not in data
            or migration.HOME_IDENTITY in data
            or migration.in_progress(data)
        ):
            return
        try:
            identity, stable = workspace_identity.snapshot(self.resources[1][2])
        except OSError:
            # A filesystem without persistent identity keeps exact old checks.
            return
        if identity != data[migration.RECEIPT]["volume"] or stable is None:
            return
        updated = {**data, migration.HOME_IDENTITY: stable}
        box.atomic_json(self.path, updated, durable=True)
        data.update(updated)

    def verify_slot_mount(self, box, data):
        staged = entrypoint_migration.RETIRE in data
        saved = guarded_devices.paths(data)
        local = staged or bool(saved) or self.engine_env is not None
        prefix = ("--remote=false",) if local else ()
        mount_env = (
            self.engine_env
            if self.engine_env is not None
            else (entrypoint_migration.engine_environment(box))
        )
        slot_check = box.ContainerCommand(
            [
                "podman",
                *prefix,
                "exec",
                "--workdir",
                "/",
                "--user",
                "0:0",
                self.record.container,
                *SYSTEM_HELPER,
                "-c",
                _SLOT_MOUNT_PROBE,
                runtime_slot.SLOT_ROOT,
            ],
            mount_env,
        )
        slot_check.guarded_spawn = True
        box.run(slot_check, capture=True, private=True, timeout=30)

    def start(self, box, data, *, verify_transition=None):
        try:
            staged = entrypoint_migration.RETIRE in data
            saved = guarded_devices.paths(data)
            local = (
                staged
                or bool(saved)
                or self.engine_env is not None
                or self.owning_engine is not None
            )
            prefix = ("--remote=false",) if local else ()
            engine_options = self._engine_options()
            mount_env = (
                self.engine_env
                if self.engine_env is not None
                else (entrypoint_migration.engine_environment(box))
            )
            with workspace_control.admission(self.path), history_recovery.budget(20):
                self._unchanged(box)
                self.require_live(box, data, running=False)
                if entrypoint_migration.RETIRE in data:
                    entrypoint_migration.verify_retirement(
                        box,
                        self.path,
                        data,
                        self.stop_token,
                        self.record.container,
                        **engine_options,
                    )
                box.check_resource_controllers(
                    data,
                    **(
                        {"engine_env": self.engine_env}
                        if self.engine_env is not None
                        else {}
                    ),
                )
                self._unchanged(box)
                # A start cut off here would leave the fence set, and a guarded
                # workspace cannot be started while it is.
                with workspace_control.finish_despite_interrupt():
                    if self.require_current_start_token:
                        if not workspace_control.mark_uncertain_if_current(
                            self.path, self.stop_token
                        ):
                            self._unchanged(box)
                            raise box.BoxError("The guarded start token changed.")
                    else:
                        workspace_control.mark_uncertain(self.path)
                    with history_recovery.fresh_budget(15):
                        box.podman(
                            *prefix,
                            "start",
                            self.record.container,
                            capture=True,
                            private=True,
                            timeout=15,
                            **engine_options,
                        )
                    # One engine read more than the checks before the start, so a
                    # speed that passed those within 20 seconds also fits here.
                    with history_recovery.fresh_budget(30):
                        info = box.inspect_owned(
                            {**data, "container": self.record.container},
                            **({"local_only": True} if local else {}),
                            **engine_options,
                        )
                        self.require_live(box, data, running=True)
                        if (
                            entrypoint_migration.RETIRE in data
                            and not entrypoint_migration.running_replacement(info)
                        ):
                            raise box.BoxError(
                                "Could not verify the staged replacement running; the original is retained."
                            )
                        if verify_transition is not None:
                            verify_transition()
                    workspace_control.finish_transition(self.path)
                self._unchanged(box)
            # A restored base image may not have Python before bootstrap.
            # This passive check uses no forwarded credentials or native CLI.
            command = box.ContainerCommand(
                [
                    "podman",
                    *prefix,
                    "exec",
                    "--workdir",
                    "/",
                    "--user",
                    "0:0",
                    self.record.container,
                    "/bin/sh",
                    "-c",
                    _PASSIVE_MOUNT_PROBE,
                    "oc-box",
                    box.container_project(data),
                    data["home"],
                ],
                mount_env,
            )
            command.guarded_spawn = True
            box.run(command, capture=True, private=True, timeout=30)
            if (
                getattr(self.record, "layout", native_runtime_guard.LEGACY_LAYOUT)
                == native_runtime_guard.SLOT_LAYOUT
            ):
                if data.get("ready") is True:
                    self.verify_slot_mount(box, data)
                else:
                    # Fresh base images may not have /usr/bin/python3 before
                    # install_baseline; verify_slot_mount runs right after it.
                    slot_dir_check = box.ContainerCommand(
                        [
                            "podman",
                            *prefix,
                            "exec",
                            "--workdir",
                            "/",
                            "--user",
                            "0:0",
                            self.record.container,
                            "/bin/sh",
                            "-c",
                            'test -d "$1" && test -r "$1" && /bin/ls -A "$1" >/dev/null',
                            "oc-box",
                            runtime_slot.SLOT_ROOT,
                        ],
                        mount_env,
                    )
                    slot_dir_check.guarded_spawn = True
                    box.run(slot_dir_check, capture=True, private=True, timeout=30)
            if saved:
                # Check the passive runtime identity can see and access the
                # nodes, without opening them or asking the driver for I/O.
                device_check = box.ContainerCommand(
                    [
                        "podman",
                        *prefix,
                        "exec",
                        "--workdir",
                        "/",
                        "--user",
                        "0:0",
                        self.record.container,
                        "/bin/sh",
                        "-c",
                        'denied=0; for node; do test -c "$node" || exit 1; '
                        'if ! test -r "$node" || ! test -w "$node"; then denied=1; fi; '
                        'done; if test "$denied" = 1; then '
                        'printf "oc-box-device-permission\\n"; exit 52; fi',
                        "oc-box",
                        *saved,
                    ],
                    mount_env,
                )
                device_check.guarded_spawn = True
                result = box.run(
                    device_check, capture=True, private=True, timeout=30, check=False
                )
                if result.returncode != 0:
                    if staged:
                        raise box.BoxError(
                            f"{guarded_devices.DeviceError('access')} "
                            "This attempt did not retire the original."
                        )
                    if (result.returncode, result.stdout) != (
                        52,
                        "oc-box-device-permission\n",
                    ):
                        raise box.BoxError(str(guarded_devices.DeviceError("access")))
                    startup_output.line(
                        "oc-box: Could not verify access to a saved device. "
                        "Continuing with the existing container; tools may not be able "
                        "to use that device.",
                        file=sys.stderr,
                        flush=True,
                    )
            if entrypoint_migration.RETIRE in data:
                with workspace_control.admission(self.path):
                    self._unchanged(box)
                    self.require_live(box, data, running=True)
                    entrypoint_migration.verify_retirement(
                        box,
                        self.path,
                        data,
                        self.stop_token,
                        self.record.container,
                        after_start=True,
                        **engine_options,
                    )
                    self._remember_home_identity(box, data)
            return info
        except workspace_control.ControlError as exc:
            raise box.BoxError(str(exc)) from None
        except history_recovery.RecoveryError:
            raise box.BoxError(
                "Guarded container start could not be verified; existing data is retained."
            ) from None

    def ready(self, box, data):
        """Only the verified foreground owner can acknowledge this transition."""
        try:
            with workspace_control.admission(self.path):
                self._unchanged(box)
                self.require_live(box, data, running=True)
                self.host.command(box)
                if self.record.ready:
                    self._unchanged(box)
                    return
                completed = replace(self.record, ready=True)
                # Order the ready acknowledgement with explicit stop intent.
                with workspace_control.retirement_gate(self.path):
                    self._unchanged(box)
                    self._publish(box, self.record, completed)
                    self.record = completed
        except workspace_control.ControlError as exc:
            raise box.BoxError(str(exc)) from None


def current():
    return _ACTIVE.get()


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class ReviewedEngine:
    """Keep the one Studio conversion's providerless local Podman binding."""

    environment: tuple[tuple[str, str], ...]
    executable: Callable[[], tuple[str, str]]
    store: tuple[tuple[Path, int, int], ...]

    def prefix(self, box):
        try:
            path, local = self.executable()
            if local != "--remote=false" or not path.startswith("/proc/"):
                raise ValueError
            for root, device, inode in self.store:
                row = root.lstat()
                if (
                    root.resolve(strict=True) != root
                    or not stat.S_ISDIR(row.st_mode)
                    or row.st_uid != os.getuid()
                    or (row.st_dev, row.st_ino) != (device, inode)
                ):
                    raise ValueError
            graph, runtime, volume = (row[0] for row in self.store)
        except (OSError, ValueError):
            raise box.BoxError(
                "The reviewed local Podman executable or store changed."
            ) from None
        return (
            path,
            local,
            f"--root={graph}",
            f"--runroot={runtime}",
            f"--volumepath={volume}",
        )

    def command(self, box, argv):
        start = 2 if argv[1:2] == ["--remote=false"] else 1
        return [*self.prefix(box), *argv[start:]]


_REVIEWED_ENGINE = ContextVar("oc_box_reviewed_conversion_engine", default=None)


def reviewed_engine():
    scope = current()
    if scope is not None:
        return getattr(scope, "owning_engine", None)
    return _REVIEWED_ENGINE.get()


@contextlib.contextmanager
def reviewed_engine_scope(engine):
    """Borrow only the engine, not the owning admission or its credentials."""
    if engine is None:
        yield
        return
    token = _REVIEWED_ENGINE.set(engine)
    try:
        yield
    finally:
        _REVIEWED_ENGINE.reset(token)


def private_python(arguments):
    """Pin launcher-authored Python snippets without changing native tool PATH."""
    if not arguments or arguments[0] != "python3":
        return arguments
    index = 1
    while index < len(arguments) and arguments[index] in ("-I", "-S", "-B"):
        index += 1
    if index < len(arguments) and arguments[index] == "-c":
        return [*SYSTEM_HELPER, *arguments[index:]]
    return arguments


def bound_command(arguments, digest, *, layout=native_runtime_guard.LEGACY_LAYOUT):
    if layout not in (
        native_runtime_guard.LEGACY_LAYOUT,
        native_runtime_guard.SLOT_LAYOUT,
    ):
        raise ValueError("Unsupported guarded runtime layout.")
    arguments = private_python(arguments)
    if PREFIX + "/bin/opencode" not in arguments:
        return arguments
    extra = ("--slot",) if layout == native_runtime_guard.SLOT_LAYOUT else ()
    return [
        *SYSTEM_HELPER,
        "-c",
        native_preflight.EXEC_SOURCE,
        PREFIX,
        digest,
        *extra,
        *arguments,
    ]


def client_engine(box, path, data):
    """Select the local device-backed store before verifying a live client."""
    if not data.get("devices") or load(box, path) is None:
        return None
    guarded = current()
    if guarded is not None and guarded.path == path and guarded.engine_env is not None:
        return guarded.engine_env.copy()
    return entrypoint_migration.engine_environment(box)


def bind_client(box, path, data, connection, *, engine_env=None):
    if entrypoint_migration.RETIRE in data:
        raise box.BoxError(entrypoint_migration.RETIRE_PENDING)
    # These are host-private execution selectors, never trusted from the
    # socket's payload or the native readiness frame.
    connection.pop("_runtime_container", None)
    connection.pop("_runtime_digest", None)
    connection.pop("_runtime_layout", None)
    record = load(box, path)
    if record is None:
        return None
    if data.get("devices") and engine_env is None:
        engine_env = client_engine(box, path, data)
    record_layout = getattr(record, "layout", native_runtime_guard.LEGACY_LAYOUT)
    record_slot = getattr(record, "slot_volume", "")
    slot_ok = True
    if record_layout == native_runtime_guard.SLOT_LAYOUT:
        try:
            expected_slot = runtime_slot.slot_volume_name(data.get("id"))
        except runtime_slot.SlotError:
            slot_ok = False
        else:
            slot_ok = record_slot == expected_slot and data.get("slot_volume") in (
                None,
                expected_slot,
            )
    elif data.get("slot_volume"):
        slot_ok = False
    if (
        not slot_ok
        or not record.ready
        or record.version != connection.get("version")
        or record.volume != data.get("home_volume")
        or record.container
        != _inspect(
            box,
            path,
            data,
            running=True,
            attach_only=True,
            **({"engine_env": engine_env} if engine_env is not None else {}),
            **(
                {"layout": record_layout}
                if record_layout == native_runtime_guard.SLOT_LAYOUT
                else {}
            ),
        )[0]
    ):
        raise box.BoxError(
            "The live lease does not match the guarded runtime and private resources."
        )
    connection["_runtime_container"] = record.container
    connection["_runtime_digest"] = record.digest
    connection["_runtime_layout"] = record_layout
    return engine_env


def _require_removable(box, data, converting):
    """Refuse an optional enrollment that this computer could never purge."""
    reason = purge_blocker(box)
    if not reason:
        return
    if (
        converting
        or entrypoint_migration.RETIRE in data
        or entrypoint_migration.RECEIPT in data
    ):
        # Refusing would leave a legacy workspace with no way to start.
        print(
            "oc-box: Note: this replacement switches on the runtime guard, and "
            f"oc-box cannot purge a guarded workspace on this computer. {reason}",
            file=sys.stderr,
        )
        return
    raise box.BoxError(
        "The runtime guard was not switched on, because oc-box could not "
        f"purge a guarded workspace on this computer. {reason} "
        "Start without --runtime-guard."
    )


@contextlib.contextmanager
def admit(
    box,
    path,
    data,
    args,
    previous,
    *,
    prepare_replacement=None,
    engine_env=None,
    studio_review=None,
):
    """Run before the vault/readiness path; the caller holds the workspace lock."""
    command = args.command
    supervised = studio_supervised()
    if supervised and studio_review is None:
        raise box.BoxError(str(native_preflight.studio_approval.Unverified()))
    requested = getattr(args, "convert_legacy_container", False)
    rebuild = getattr(args, "rebuild_legacy_container", False)
    pending = entrypoint_migration.FIELD in data
    if entrypoint_migration.graceful_pending(data):
        raise box.BoxError(entrypoint_migration.GRACEFUL_PENDING)
    if studio_review is not None and (
        type(studio_review) is not entrypoint_migration.GracefulReview
        or studio_review._attempt.box is not box
        or studio_review._attempt.path != path
        or studio_review._attempt.data is not data
        or command != "start"
        or requested
        or rebuild
        or previous is not None
        or entrypoint_migration.durable_registry(data)
        or not web_studio_compat.is_supported_studio_version(
            data.get("opencode_version")
        )
        or not isinstance(engine_env, dict)
    ):
        raise box.BoxError(entrypoint_migration.REFUSED)
    owning_engine = None
    if studio_review is not None:
        owning_engine = getattr(studio_review._attempt.graceful, "owning_engine", None)
        if (
            type(owning_engine) is not ReviewedEngine
            or dict(owning_engine.environment) != engine_env
        ):
            raise box.BoxError(entrypoint_migration.REFUSED)
    retirement_env = None
    if entrypoint_migration.RETIRE in data:
        entrypoint_migration.retirement_target(box, data)
        if command != "start":
            raise box.BoxError(entrypoint_migration.RETIRE_PENDING)
        retirement_env = entrypoint_migration.engine_environment(box)
        entrypoint_migration.require_local_engine(box, retirement_env)
    if pending and (command != "start" or not (requested or rebuild)):
        raise box.BoxError(entrypoint_migration.PENDING)
    if entrypoint_migration.needs_bootstrap(data) and command != "start":
        raise box.BoxError(
            "The replacement OS needs baseline setup. Use owning 'oc-box start'."
        )
    if command not in ("start", "web", "sync"):
        raise box.BoxError(
            "This operation is unavailable on a runtime-guarded workspace. "
            "Use guarded start or sync with the admitted version, or back up the workspace."
        )
    if data.get("restore_incomplete"):
        raise box.BoxError(
            "This workspace has an incomplete restore. Preserve it and restore the "
            "original backup to a fresh destination before using the guarded runtime."
        )
    fresh_slot_bootstrap = (
        bool(data.get("slot_volume"))
        and data.get("ready") is False
        and (previous is None or not previous.ready)
        and command == "start"
    )
    if data.get("ready") is not True and not fresh_slot_bootstrap:
        raise box.BoxError(
            "Guarded startup requires a workspace that completed setup. Inspect "
            "'oc-box status --table' and preserve the existing workspace before retrying."
        )
    if data.get("distro") == "alpine":
        raise box.BoxError(
            "Guarded OpenCode upgrades do not support Alpine. Back up this workspace "
            "and use a separate workspace on a supported distribution for the new runtime."
        )
    if getattr(args, "import_session", None):
        raise box.BoxError(
            "Guarded startup cannot import a host session as part of this launch. "
            "Retry without --import-session."
        )
    if getattr(args, "device", None) or getattr(args, "clear_devices", False):
        raise box.BoxError(
            "Guarded startup cannot change registered device mappings. Retry without "
            "--device or --clear-devices to keep the current mappings."
        )
    if getattr(args, "podman_arg", None) or getattr(args, "clear_podman_args", False):
        raise box.BoxError(
            "Guarded startup cannot change registered Podman options. Retry without "
            "--podman-arg or --clear-podman-args."
        )
    if data.get("podman_args"):
        raise box.BoxError(
            "Guarded startup cannot verify this workspace's saved custom Podman options. "
            "Inspect 'oc-box status --table'; preserve the existing workspace and use "
            "a separate standard workspace if those options are not needed."
        )
    try:
        saved = guarded_devices.paths(data)
        if saved:
            if getattr(args, "persisted", False):
                raise box.BoxError(
                    "This guarded operation requires a workspace without device mappings. "
                    "Keep the mappings; ordinary guarded startup and live history sync are separate."
                )
            if retirement_env is None:
                retirement_env = entrypoint_migration.engine_environment(box)
    except guarded_devices.DeviceError as exc:
        raise box.BoxError(str(exc)) from None
    baseline = (
        previous.version if previous is not None else data.get("opencode_version")
    )
    if release_key(baseline) is None:
        raise box.BoxError(
            "The runtime safeguard requires an existing stable OpenCode 2.x workspace."
        )
    if previous is None and command != "start":
        raise box.BoxError("Use owning 'oc-box start --runtime-guard' to enroll.")
    if retirement_env is None:
        retirement_env = (
            engine_env
            if engine_env is not None
            else entrypoint_migration.engine_environment(box)
        )
    target_layout = (
        getattr(previous, "layout", native_runtime_guard.LEGACY_LAYOUT)
        if previous is not None
        else (
            native_runtime_guard.SLOT_LAYOUT
            if data.get("slot_volume")
            else native_runtime_guard.LEGACY_LAYOUT
        )
    )
    if target_layout == native_runtime_guard.SLOT_LAYOUT:
        if saved:
            raise box.BoxError(
                "Protected runtime slots do not support custom device mappings."
            )
        if requested or rebuild or pending:
            raise box.BoxError(
                "Protected runtime slots cannot be combined with legacy container conversion or rebuild."
            )
        try:
            expected_slot = runtime_slot.slot_volume_name(data.get("id"))
        except runtime_slot.SlotError:
            raise box.BoxError(
                "Runtime safeguard resource identity changed; no new startup was admitted."
            ) from None
        if (
            previous is not None
            and getattr(previous, "slot_volume", "") != expected_slot
        ) or data.get("slot_volume") not in (None, expected_slot):
            raise box.BoxError(
                "Runtime safeguard resource identity changed; no new startup was admitted."
            )
    elif data.get("slot_volume"):
        raise box.BoxError(
            "Runtime safeguard resource identity changed; no new startup was admitted."
        )
    source_id = None
    if studio_review is not None:
        source_id = studio_review.container_id
        resources = None
    elif pending:
        resources = None
    else:
        try:
            resources = _inspect(
                box,
                path,
                data,
                running=False,
                engine_env=retirement_env,
                **(
                    {"layout": target_layout}
                    if target_layout == native_runtime_guard.SLOT_LAYOUT
                    else {}
                ),
            )
        except box.BoxError as exc:
            if command != "start" or not getattr(exc, "legacy_entrypoint", False):
                raise
            if previous is not None:
                raise box.BoxError(
                    "This legacy container is already bound to a verified runtime floor. "
                    "In-place replacement is unavailable; preserve it with a full backup."
                ) from None
            source_id = exc.legacy_entrypoint
            resources = None
    converting = pending or source_id is not None
    if converting and (
        previous is not None
        or any(
            getattr(args, option, None)
            for option in (
                "distro",
                "cpus",
                "memory",
                "pids_limit",
                "clear_devices",
                "clear_podman_args",
            )
        )
    ):
        raise box.BoxError(
            "Legacy container replacement cannot change resource settings or rebind an enrolled runtime."
        )
    if (requested or rebuild) and not converting:
        if entrypoint_migration.RETIRE in data:
            raise box.BoxError(
                "The replacement is already staged; use owning 'oc-box start'. "
                "Do not bypass any uncertainty refusal."
            )
        raise box.BoxError("No eligible legacy container entrypoint to replace.")
    if rebuild and not pending:
        raise box.BoxError(
            "Container OS rebuild is available only after a verified snapshot failure."
        )
    if previous is None and target_layout != native_runtime_guard.SLOT_LAYOUT:
        # Slot workspaces were checked when their resources were created.
        _require_removable(box, data, converting)
    if previous and (previous.container, previous.volume) != (
        resources[0],
        data["home_volume"],
    ):
        raise box.BoxError(
            "Runtime safeguard resource identity changed; no new startup was admitted."
        )
    try:
        token = (
            entrypoint_migration.accept_graceful(studio_review)
            if studio_review is not None
            else workspace_control.capture(path)
        )
    except entrypoint_migration.Unverified:
        raise box.BoxError(entrypoint_migration.REFUSED) from None
    except workspace_control.ControlError as exc:
        if exc.category == "uncertain-control":
            raise box.BoxError(
                "The prior container transition is uncertain. No native launch was admitted. "
                "Inspect the stopped resources and preserve a backup; do not reset or downgrade to bypass the fence."
            ) from None
        raise box.BoxError(str(exc)) from None
    if converting:
        if saved and "CONTAINERS_CONF_OVERRIDE" in retirement_env:
            raise box.BoxError(str(guarded_devices.DeviceError("override")))
        if studio_review is None:
            entrypoint_migration.consent(box, args, data)
    with pinned_host(box) as host:
        version = _host_release(box, host)
        opencode_compat.require_runtime_release(version)
        if getattr(args, "_opencode_release", version) != version:
            raise box.BoxError(
                "The host OpenCode changed while selecting the guarded runtime."
            )
        key = release_key(version)
        if (
            key is None
            or key < release_key(baseline)
            or (
                studio_review is not None
                and not web_studio_compat.is_supported_studio_version(version)
            )
        ):
            raise box.BoxError(
                f"The guarded workspace will not launch below or outside its admitted OpenCode 2.x runtime ({baseline}). "
                "Changing executables does not roll back state."
            )
        transition = previous is None or version != baseline
        if transition and command != "start":
            raise box.BoxError(
                "Only owning 'oc-box start' can admit a new guarded OpenCode runtime."
            )
        if not transition and not previous.ready and command != "start":
            raise box.BoxError(
                "The guarded runtime has not completed owner readiness; retry owning start."
            )
        recheck = getattr(args, "runtime_guard", False)
        if not transition and not (recheck and not previous.ready):
            digest = previous.digest
        elif (
            previous is None
            or recheck
            or entrypoint_migration.RETIRE in data
            or entrypoint_migration.needs_bootstrap(data)
        ):
            # Enrollment and migration keep the isolated proof. Advancing an
            # existing floor does not depend on the disposable SDK installer.
            digest = (
                _studio_candidate_digest(
                    box, path, host, version, studio_review, owning_engine, token
                )
                if supervised
                else _candidate_digest(box, path, host, version, recheck=recheck)
            )
            if not transition and digest != previous.digest:
                raise box.BoxError(
                    "The host OpenCode is not the exact recorded native artifact; guarded startup refused."
                )
        else:
            # Do not let a repackaged binary strand the workspace at an
            # uninstalled digest. Confirm the official bytes first, then
            # enforce them as usual on the installed runtime and native helpers.
            digest = _official_digest(box, version, host.digest)
            startup_output.line(
                f"oc-box: OpenCode {version} has not been checked in isolation for "
                "this upgrade. Continuing with runtime and workspace verification.",
                file=sys.stderr,
                flush=True,
            )
        if digest != host.digest:
            raise box.BoxError(
                "The host OpenCode is not the exact verified native artifact; guarded startup refused."
            )
        if converting:
            if prepare_replacement is None:
                raise box.BoxError(
                    "Legacy container replacement requires owning credential validation."
                )
            # Keep the isolated preflight ahead of unlock, but never retire
            # the original OS before the owning launch can unlock its vault.
            args._opencode_release = version
            prepare_replacement()
            box.check_guarded_exec_environment(data, retirement_env)
            host.command(box)
            if studio_review is None:
                entrypoint_migration.convert(
                    box,
                    path,
                    data,
                    token,
                    source_id,
                    rebuild=rebuild,
                    env=retirement_env,
                )
            else:
                attempt = studio_review._attempt
                entrypoint_migration.convert(
                    box,
                    path,
                    data,
                    token,
                    source_id,
                    graceful=attempt.graceful,
                    deadline=attempt.deadline,
                    review=studio_review,
                )
            with reviewed_engine_scope(owning_engine):
                resources = _inspect(
                    box, path, data, running=False, engine_env=retirement_env
                )
        record = (
            previous
            if not transition
            else native_runtime_guard.Record(
                container=resources[0],
                volume=data["home_volume"],
                version=version,
                digest=digest,
                ready=False,
                layout=target_layout,
                slot_volume=(
                    runtime_slot.slot_volume_name(data["id"])
                    if target_layout == native_runtime_guard.SLOT_LAYOUT
                    else ""
                ),
            )
        )
        scope = Admission(
            path,
            host,
            previous,
            record,
            resources,
            token,
            not record.ready,
            engine_env=retirement_env,
            owning_engine=owning_engine,
        )
        scope._unchanged(box)
        args._opencode_release = version
        marker = _ACTIVE.set(scope)
        try:
            yield scope
        finally:
            _ACTIVE.reset(marker)


def container_digest(box, data, *, materialize=False, layout=None):
    scope = current()
    scope._unchanged(box)
    active_layout = (
        getattr(scope.record, "layout", native_runtime_guard.LEGACY_LAYOUT)
        if layout is None
        else layout
    )
    if active_layout == native_runtime_guard.SLOT_LAYOUT:
        if materialize:
            raise box.BoxError(
                "In-container npm materialization is forbidden for digest-slot workspaces."
            )
        options = ("--slot", scope.record.digest)
    elif active_layout == native_runtime_guard.LEGACY_LAYOUT:
        options = (
            ("--materialize", scope.record.version, scope.record.digest)
            if materialize
            else ()
        )
    else:
        raise box.BoxError("Unsupported guarded runtime layout.")
    try:
        result = box.podman(
            "exec",
            "--workdir",
            "/",
            scope.record.container,
            *SYSTEM_HELPER,
            "-c",
            native_preflight.FINGERPRINT_SOURCE,
            PREFIX,
            *options,
            capture=True,
            private=True,
            check=False,
            timeout=30,
            stdin=subprocess.DEVNULL,
        )
        digest = result.stdout.strip()
        return digest if result.returncode == 0 and _HASH.fullmatch(digest) else None
    except (box.BoxError, OSError, UnicodeError, ValueError):
        return None


def verify_container(box, data):
    if container_digest(box, data) != current().record.digest:
        raise box.BoxError(
            "Live container OpenCode did not match the admitted artifact. "
            "The guarded version remains reserved; no older binary was started."
        )


def install_container(box, data):
    """Resolve the package without ever running npm's native postinstall."""
    scope = current()
    if (
        getattr(scope.record, "layout", native_runtime_guard.LEGACY_LAYOUT)
        == native_runtime_guard.SLOT_LAYOUT
    ):
        raise box.BoxError(
            "In-container npm installation is forbidden for digest-slot workspaces; "
            "stage the slot on the host while stopped."
        )
    scope._unchanged(box)
    command = box.ContainerCommand(
        [
            "podman",
            *(("--remote=false",) if scope.engine_env is not None else ()),
            "exec",
            "--workdir",
            "/",
            scope.record.container,
            *SYSTEM_HELPER,
            "-c",
            _INSTALL_SOURCE,
            PREFIX,
            scope.record.version,
        ],
        scope.engine_env.copy()
        if scope.engine_env is not None
        else box.maintenance_host_env(),
    )
    command.guarded_spawn = True
    box.run(
        command, stdin=subprocess.DEVNULL, timeout=600, preparation="native-cli-install"
    )
    if container_digest(box, data, materialize=True) != scope.record.digest:
        raise box.BoxError(
            "Live container OpenCode could not be materialized from the verified artifact. "
            "The guarded version remains reserved; no older binary was started."
        )

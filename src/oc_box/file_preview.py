"""Mount attestation and click selection for native workspace file opening."""

import json
import os
import posixpath
import re
import stat
import subprocess
import sys
import unicodedata

if __package__:
    from . import file_preview_host, runtime_slot, startup_output
    from .file_preview_host import InactiveMountSource
else:
    import file_preview_host
    import runtime_slot
    import startup_output
    from file_preview_host import InactiveMountSource

RELEASE = re.compile(r"2\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
ROOTS = "OC_BOX_FILE_PREVIEW_ROOTS"
ALT_CLICK = "OC_BOX_FILE_PREVIEW_ALT_CLICK"
NOTICE = (
    "oc-box: Experimental host file opening requires an ordinary "
    "native OpenCode 2 workspace with verified mounts; host opening is off."
)


def supports(release):
    """Eligibility only; the native TUI hook must verify its own contract."""
    return isinstance(release, str) and RELEASE.fullmatch(release) is not None


def client_gesture(release=None):
    """Select a click modifier or return a fixed terminal/version refusal."""
    if release is not None and not supports(release):
        return None, "native-version-unsupported"
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        return None, "not-interactive"
    if __package__:
        from . import host_drop
    else:
        import host_drop
    try:
        profile = host_drop.preflight(release)
    except host_drop.DropError:
        return None, "terminal-profile-unverified"
    if profile == "konsole":
        return "ctrl", None
    if profile == host_drop.WINDOWS_TERMINAL_WSL:
        # Windows Terminal handles Ctrl-click on OSC 8 links itself and does
        # not deliver an SGR mouse-down to the application.
        return "alt", None
    # Kitty's optional remote control can inject terminal input.
    return None, "terminal-profile-unsupported"


def report_unavailable(reason):
    startup_output.line(
        f"oc-box: Experimental host opening is off ({reason}).", flush=True
    )


def _root(path):
    return (
        isinstance(path, str)
        and path.startswith("/")
        and not path.startswith("//")
        and path != "/"
        and posixpath.normpath(path) == path
        and not any(unicodedata.category(char) in {"Cc", "Cf", "Cs"} for char in path)
        and len(path.encode("utf-8")) < 4096
    )


def verify_roots(box, data, info, *, extra_mounts=False):
    """Only the registered project bind and named workspace home are trusted.

    ``extra_mounts`` tolerates mounts at other destinations. The project, home
    and slot checks stay the same.
    """
    project, home = box.container_project(data), data.get("home")
    slot_root = runtime_slot.SLOT_ROOT
    if (
        not all(map(_root, (project, home)))
        or project == home
        or slot_root in (project, home)
        or any(
            path.split("/")[1] in ("dev", "proc", "sys", "run")
            for path in (project, home)
        )
    ):
        return None
    container = info.get("Id")
    labels = info.get("Config", {}).get("Labels", {})
    state = info.get("State", {})
    mounts = info.get("Mounts")
    if (
        not isinstance(container, str)
        or not re.fullmatch("[0-9a-f]{64}", container)
        or not isinstance(labels, dict)
        or labels.get(box.LABEL) != data.get("id")
        or not isinstance(state, dict)
        or state.get("Running") is not True
        or not isinstance(mounts, list)
    ):
        return None
    ident = data.get("id")
    slot_name = (
        runtime_slot.slot_volume_name(ident)
        if isinstance(ident, str) and re.fullmatch(r"[0-9a-f]{32}", ident)
        else None
    )
    allowed = (project, home, slot_root) if slot_name is not None else (project, home)
    by_destination = {}
    for mount in mounts:
        if not isinstance(mount, dict):
            return None
        dest = mount.get("Destination")
        if extra_mounts and dest not in allowed:
            continue
        # Leave custom data mounts entirely out of this experiment. Kernel
        # mount IDs also guard runtime-generated mounts not in inspect.
        if dest not in allowed or dest in by_destination:
            return None
        by_destination[dest] = mount
    bind, volume = by_destination.get(project, {}), by_destination.get(home, {})
    if (
        bind.get("Type") != "bind"
        or bind.get("Source") != data.get("project")
        or volume.get("Type") != "volume"
        or not isinstance(data.get("home_volume"), str)
        or volume.get("Name") != data["home_volume"]
        or not _root(volume.get("Source"))
    ):
        return None
    if slot_root in by_destination:
        slot = by_destination[slot_root]
        if (
            data.get("slot_volume") not in (None, slot_name)
            or not runtime_slot.is_valid_slot_mount(slot, slot_name)
            or not _root(slot.get("Source"))
            or slot["Source"] in (volume["Source"], data.get("project"))
        ):
            return None
    return container, (project, home), volume["Source"]


def _inspect(box, kind, name, *, engine_env=None):
    env = engine_env.copy() if engine_env is not None else box.maintenance_host_env()
    result = box.podman(
        *(("--remote=false",) if engine_env is not None else ()),
        kind,
        "inspect",
        name,
        capture=True,
        check=False,
        private=True,
        timeout=5,
        env=file_preview_host.without_windows_path(env),
    )
    if result.returncode or len(result.stdout) > 1024 * 1024:
        return None
    entries = json.loads(result.stdout)
    if isinstance(entries, list) and len(entries) == 1 and isinstance(entries[0], dict):
        return entries[0]
    return None


def _mount_identity(path):
    # Compare the directory object without relying on rootless UID projection.
    if not _root(path) or os.path.realpath(path) != path:
        return None
    info = os.stat(path, follow_symlinks=False)
    if not stat.S_ISDIR(info.st_mode):
        return None
    return str(info.st_dev), str(info.st_ino)


def _volume_source(box, data, volume, source):
    if (
        volume.get("Name") != data["home_volume"]
        or volume.get("Driver") != "local"
        or volume.get("Scope") != "local"
        or volume.get("Mountpoint") != source
        or volume.get("Options") not in (None, {})
        or (volume.get("Labels") or {}).get(box.LABEL) != data["id"]
    ):
        return None
    project = _mount_identity(data["project"])
    home = _mount_identity(source)
    return (project, home) if project and home else None


def client_binding(
    box, data, connection, *, engine_env=None, notify=True, custom_args=False
):
    """Verify the project and private home mounts for an existing owner.

    ``custom_args`` admits a workspace created with --podman-arg. Only callers
    that never read through container paths may set it.
    """
    binding = None
    release = data.get("opencode_version")
    custom = custom_args and bool(data.get("podman_args"))
    if (
        supports(release)
        and connection.get("version", release) == release
        and connection.get("workspace") == data.get("id")
        and data.get("ready") is True
        and (custom or not data.get("podman_args"))
        and not data.get("restore_incomplete")
    ):
        try:
            info = _inspect(box, "container", data["container"], engine_env=engine_env)
            verified = (
                verify_roots(box, data, info, extra_mounts=custom)
                if info is not None
                else None
            )
            if verified is not None:
                container, roots, source = verified
                volume = _inspect(
                    box, "volume", data["home_volume"], engine_env=engine_env
                )
                slot_mount = next(
                    (
                        mount
                        for mount in info.get("Mounts", [])
                        if isinstance(mount, dict)
                        and mount.get("Destination") == runtime_slot.SLOT_ROOT
                    ),
                    None,
                )
                slot_ok = True
                if slot_mount is not None:
                    slot_name = runtime_slot.slot_volume_name(data["id"])
                    slot_vol = _inspect(box, "volume", slot_name, engine_env=engine_env)
                    slot_ok = runtime_slot.is_valid_slot_volume_info(
                        slot_vol,
                        box,
                        data["id"],
                        slot_name,
                        mountpoint=slot_mount.get("Source"),
                    )
                if volume is not None and slot_ok:
                    identities = _volume_source(box, data, volume, source)
                    if identities is not None:
                        binding = (
                            container,
                            {
                                "roots": roots,
                                "identities": identities,
                            },
                        )
        except (
            OSError,
            ValueError,
            AttributeError,
            TypeError,
            KeyError,
            subprocess.SubprocessError,
            box.BoxError,
        ):
            pass
    if binding is None and notify:
        startup_output.line(NOTICE, flush=True)
    return binding


def _changeable_from_a_container(path, writable):
    """Whether any step on the way to ``path`` lies in a folder a container writes.

    The kernel reports an overlay's upper folder as the text it was given, so a
    path a container can redirect does not show what is really in use.
    """
    folders = set()
    for source in writable:
        try:
            info = os.stat(source)
        except OSError:
            continue
        folders.add((info.st_dev, info.st_ino))
    current, parts, links = "/", path.split("/")[1:], 0
    while parts:
        try:
            info = os.stat(current)
        except OSError:
            return True
        if (info.st_dev, info.st_ino) in folders:
            return True
        name = parts.pop(0)
        if name in ("", "."):
            continue
        if name == "..":
            current = os.path.dirname(current)
            continue
        step = os.path.join(current, name)
        if not os.path.islink(step):
            current = step
            continue
        links += 1
        if links > 40:
            return True
        target = os.readlink(step)
        if target.startswith("/"):
            current = "/"
        parts = target.split("/") + parts
    return False


def _chosen_overlay_folders(item, kind):
    """``upperdir`` or ``lowerdir`` folders that a container's options name.

    Podman keeps its own upper folder beside the mount source; anything else was
    chosen by whoever created the container. It matches the option by prefix.
    """
    config = item.get("HostConfig")
    for bind in (config.get("Binds") or []) if isinstance(config, dict) else []:
        fields = bind.split(":")
        if len(fields) < 3:
            continue
        managed = os.path.join(os.path.dirname(fields[0]), "upper")
        for option in fields[-1].split(","):
            name, separator, folder = option.partition("=")
            if separator and name.startswith(kind) and folder != managed:
                yield folder


def _overlay_is_unreported(item):
    """Whether an overlay mount's folders are missing, as with fuse-overlayfs.

    Podman then reports only its own merge folder, so what lies under it cannot
    be checked.
    """
    config = item.get("HostConfig")
    reported = set()
    for bind in (config.get("Binds") or []) if isinstance(config, dict) else []:
        fields = bind.split(":")
        if len(fields) >= 3 and any(
            option.startswith("lowerdir") for option in fields[-1].split(",")
        ):
            reported.add(fields[0])
    return any(
        re.search(r"/userdata/overlay/[0-9]+/merge$", str(mount.get("Source")))
        and mount.get("Source") not in reported
        for mount in item.get("Mounts") or []
        if isinstance(mount, dict)
    )


def host_export_mounts(
    box,
    data,
    container,
    *,
    refusals=None,
    engine_env=None,
    custom_args=False,
    strict=False,
):
    """Inspect the active local engine for host mounts that could see the spool.

    A running container's mount table is read from inside its view, which a
    hostile container can narrow. ``strict`` therefore also refuses any mount a
    container could have redirected, whatever the container reports.
    """
    custom = custom_args and bool(data.get("podman_args"))

    def refuse(reason):
        if refusals is not None:
            refusals.append(reason)
        return None

    if not _root(data.get("project")):
        return refuse("workspace-project-unverified")
    # `ps` and inspect share one sanitized environment. Never silently use a
    # remote server's paths as if they were local paths.
    env = engine_env.copy() if engine_env is not None else box.maintenance_host_env()
    env = file_preview_host.without_windows_path(env)
    try:

        def query(*args):
            return box.podman(
                "--remote=false",
                *args,
                capture=True,
                check=False,
                private=True,
                timeout=4,
                env=env,
            )

        phase = "container-list-unverified"
        listing = query("ps", "--all", "--quiet", "--no-trunc")
        ids = listing.stdout.splitlines()
        if (
            listing.returncode
            or container not in ids
            or len(ids) > 128
            or len(set(ids)) != len(ids)
            or not all(re.fullmatch(r"[0-9a-f]{64}", ident) for ident in ids)
        ):
            return refuse(phase)
        phase = "container-inspect-unverified"
        result = query("container", "inspect", *ids)
        if result.returncode or len(result.stdout) > 8 * 1024 * 1024:
            return refuse(phase)
        entries = json.loads(result.stdout)
        if not isinstance(entries, list) or len(entries) != len(ids):
            return refuse(phase)
        remaining = set(ids)
        sources = {data["project"]}
        inactive_sources = set()
        volumes = {}
        writable = set()
        running = []
        uppers = []
        in_use = []
        unreported = False
        phase = "workspace-registry-unverified"
        registry = box.workspace_paths()
        if len(registry) > 512:
            return refuse(phase)
        for path in registry:
            if len(sources) > 512:
                return refuse(phase)
            project = box.read_json(path).get("project")
            if not _root(project):
                return refuse(phase)
            if os.path.lexists(project):
                sources.add(project)
        phase = "container-mounts-unverified"
        for item in entries:
            ident = item.get("Id")
            if ident not in remaining:
                return refuse(phase)
            remaining.remove(ident)
            if (
                ident == container
                and verify_roots(box, data, item, extra_mounts=custom) is None
            ):
                return refuse("workspace-mounts-changed")
            state = item.get("State")
            # Only positively known inactive states get the absent-source
            # exception. Paused, restarting and unknown states stay strict.
            inactive = (
                ident != container
                and isinstance(state, dict)
                and state.get("Status")
                in ("configured", "created", "exited", "stopped")
                and state.get("Running") is False
                and state.get("Paused") is False
                and state.get("Restarting", False) is False
            )
            if not inactive:
                running.append(state.get("Pid") if isinstance(state, dict) else None)
                uppers.extend(_chosen_overlay_folders(item, "upperdir"))
                in_use.extend(_chosen_overlay_folders(item, "lowerdir"))
            mounts = item.get("Mounts")
            if not isinstance(mounts, list):
                return refuse(phase)
            unreported = unreported or (not inactive and _overlay_is_unreported(item))
            # A container also writes through an upper folder it was given.
            writable.update(_chosen_overlay_folders(item, "upperdir"))
            for mount in mounts:
                source = mount.get("Source")
                kind = mount.get("Type")
                if kind == "tmpfs" and not source:
                    continue
                if kind not in ("bind", "volume") or not _root(source):
                    return refuse("container-mount-layout-unsupported")
                if kind == "volume":
                    name = mount.get("Name")
                    if not isinstance(name, str) or not re.fullmatch(
                        r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name
                    ):
                        return refuse(phase)
                    if volumes.setdefault(name, source) != source:
                        return refuse(phase)
                (inactive_sources if inactive else sources).add(source)
                if not inactive:
                    in_use.append(source)
                if mount.get("RW") is not False:
                    writable.add(source)
        if remaining or len(sources | inactive_sources) > 512 or len(volumes) > 128:
            return refuse(phase)
        phase = "container-mounts-unverified"
        for pid in running:
            if type(pid) is not int or pid <= 0:
                return refuse(phase)
            if file_preview_host.staging_exposure(pid):
                return refuse("container-mount-exposes-staging")
        if unreported:
            return refuse("overlay-mount-unverified")
        # The kernel reports an upper folder as the text it was given, so one that
        # a container could redirect shows nothing about where writes go.
        if any(
            file_preview_host.overlaps_staging(path)
            or _changeable_from_a_container(path, writable)
            for path in uppers
        ):
            return refuse("overlay-upper-unverified")
        if strict and any(
            _changeable_from_a_container(path, writable) for path in in_use
        ):
            return refuse("mount-could-be-redirected")
        if volumes:
            phase = "volume-inspect-unverified"
            result = query("volume", "inspect", *sorted(volumes))
            if result.returncode or len(result.stdout) > 2 * 1024 * 1024:
                return refuse(phase)
            entries = json.loads(result.stdout)
            if not isinstance(entries, list) or len(entries) != len(volumes):
                return refuse(phase)
            for volume in entries:
                source = volumes.pop(volume.get("Name"))
                if (
                    volume.get("Driver") != "local"
                    or volume.get("Scope") != "local"
                    or volume.get("Mountpoint") != source
                    or volume.get("Options") not in (None, {})
                ):
                    return refuse("volume-backing-unverified")
        phase = "container-list-changed"
        listed_again = query("ps", "--all", "--quiet", "--no-trunc")
        if listed_again.returncode or sorted(ids) != sorted(
            listed_again.stdout.splitlines()
        ):
            return refuse(phase)
        # An active or registered source wins if both inventories name it.
        return (
            *sorted(sources),
            *(InactiveMountSource(path) for path in sorted(inactive_sources - sources)),
        )
    except (
        OSError,
        ValueError,
        AttributeError,
        TypeError,
        KeyError,
        subprocess.SubprocessError,
        box.BoxError,
    ):
        return refuse(phase)

"""Prepare the approval's fresh, reserved ordered store using pinned donors."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import socket
import stat
import sys
import tarfile
from threading import current_thread, main_thread
from time import monotonic
from unittest.mock import patch
from urllib.parse import urlsplit

from oc_box import (
    entrypoint_migration as migration,
    native_preflight,
    studio_approval,
    sync_config,
)
from oc_box import oc_box as box
from oc_box import opencode_v2_io as native
from oc_box import workspace_control, workspace_podman
from oc_box import web_studio_guest_durable_fence as durable

from . import conversion_owner as owner
from . import conversion_registry_fence as registry
from . import stock_store, workspace_setup


class ProvisionRefused(ValueError):
    def __init__(self):
        super().__init__("conversion-approval-provision-unverified")


def _require(condition):
    if not condition:
        raise ProvisionRefused()


class _Isolation:
    """The actual approval namespace and lifetime are rooted in the nursery."""

    def __init__(self, files, nursery):
        fd = os.open("/proc/self/ns/net", os.O_RDONLY | os.O_CLOEXEC)
        files.callback(os.close, fd)
        self.net, self.nursery, self.boot = fd, nursery, nursery.identity.boot
        self.check()

    def check(self, pid=None):
        _require(
            sys.platform == "linux"
            and os.uname().machine == "x86_64"
            and os.getuid() == os.geteuid() != 0
            and os.getgid() == os.getegid()
            and os.environ.get("OC_BOX_CONTAINER") != "1"
            and "container" not in os.environ
            and not any(
                os.path.lexists(path) for path in ("/.dockerenv", "/run/.containerenv")
            )
            and {name for _, name in socket.if_nameindex()} == {"lo", registry._VETH}
            and studio_approval.boot_identity() == self.boot
        )
        selected = os.fstat(self.net)
        _require(os.path.samestat(selected, os.stat("/proc/self/ns/net")))
        if pid is not None:
            _require(os.path.samestat(selected, os.stat(f"/proc/{pid}/ns/net")))
        self.nursery.wire.live()


class _ApprovalStore(workspace_setup._CaseStore):
    def check(self, deadline):
        workspace_setup._until(deadline, 1)
        _require(
            current_thread() is main_thread() and os.getppid() == self._handoff.parent
        )
        self._recheck()
        self._engine.recheck()  # The engine checks the nursery's private namespace.


def _preflight_image(handoff, store, context, donor, deadline):
    args, runner = handoff.args, handoff.runner
    git = runner.clean_git(
        args.runner, context.runner_commit, trusted_guest_checkout=True
    )
    # The signed runner's verifier binds the OCI singleton, all layers and
    # exact config. Reopen nothing between that check and the native load.
    verified = runner.companion(
        args.runner / "tools/studio_guest_deployment.py",
        git,
        args.runner,
    )[0]
    contract = runner.companion(
        args.runner / ("tools/" + runner._CONTRACT),
        git,
        args.runner,
    )[0]
    path = args.preflight_image_archive
    digest = handoff.receipt["preflight_image_archive_sha256"]
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb", buffering=0) as stream:
        stamp = runner.stamp(os.fstat(stream.fileno()))
        _require(stamp == runner.stamp(path.lstat()))
        image = verified._preflight_image(runner, contract, path, digest, deadline)
        _require(
            stamp
            == runner.stamp(os.fstat(stream.fileno()))
            == runner.stamp(path.lstat())
        )
        store._command(("load",), deadline, seconds=300, stdin=stream)
        _require(
            stamp
            == runner.stamp(os.fstat(stream.fileno()))
            == runner.stamp(path.lstat())
        )
    reference = native_preflight.STAGE_IMAGES["x86_64"]
    row = donor._inspect(store, "image", reference, deadline)
    _require(
        owner._image(row["Id"]) == image
        and row["Digest"] == reference.split("@")[1]
        and row["Os"] == "linux"
        and row["Architecture"] == "amd64"
    )
    return image


def _identities(store, deadline):
    rows = []
    for args in stock_store._INVENTORIES:
        raw = store._command(args, deadline)
        _require(not raw or raw.endswith(b"\n"))
        values = raw.decode("ascii").splitlines()
        if args[0] == "image":
            values = [owner._image(value) for value in values]
        _require(len(values) == len(set(values)) and len(values) <= 4)
        rows.append(set(values))
    return tuple(rows)


@dataclass(frozen=True, slots=True, repr=False)
class Preparation:
    environment: dict
    target: owner.StoppedLegacy
    session: str
    native_digest: str
    engine: object
    isolation: _Isolation
    recheck: object
    inspect: object
    request: object
    top: object
    final: object


@contextmanager
def prepare(handoff, *, disk_mount, context, nursery, warm_sdk, deadline):
    """Seed the legacy generation with the production network settings behind deny."""
    # The primary integration supplies the exact candidate-tracked decline
    # donor. Missing donor material cannot select a standalone store.
    from . import conversion_decline as donor

    args, runner = handoff.args, handoff.runner
    with ExitStack() as files:
        isolation = _Isolation(files, nursery)
        donor._admit(
            handoff, context, disk_mount, deadline, approval_check=isolation.check
        )
        source = runner.companion(
            args.source / donor._DONOR, handoff.source_git(), args.source
        )[0]
        ordered = donor._OrderedStore.pin(
            files, handoff, context, isolation, disk_mount
        )
        image_archive, image, image_current = files.enter_context(
            workspace_setup._offline_image(handoff, source, deadline)
        )
        digest = handoff.receipt["native_sha256"]
        binary, binary_current = files.enter_context(
            native._pinned_history_source_binary(args.opencode_v2, digest, deadline)
        )
        launcher = donor._pin(files, args.oc_box)
        binary_path = donor._pin(files, args.opencode_v2)
        _require(os.path.samestat(os.stat(binary), os.fstat(binary_path.fd)))
        root, runtime = args.batch / "a", args.batch / "a/r"
        _require(
            len(
                os.fsencode(
                    runtime / f"oc-box-live-{os.getuid()}" / ("0" * 24 + ".sock")
                )
            )
            < 108
        )
        root.mkdir(mode=0o700)
        _require(disk_mount(root) == handoff.mount)
        env = donor._environment(root, ordered.root)
        native_path = root / "bin/opencode"
        native_path.symlink_to(args.opencode_v2)
        files.enter_context(patch.dict(os.environ, env, clear=True))
        engine = donor._Engine(files, root, handoff, isolation, ordered, env, deadline)
        bin_pin = donor._pin(files, native_path.parent, directory=True)

        def executables():
            for pin in (launcher, binary_path, bin_pin):
                pin.recheck()
            binary_current()
            _require(
                native_path.readlink() == args.opencode_v2
                and tuple(native_path.parent.iterdir()) == (native_path,)
            )

        store = _ApprovalStore(handoff, engine, executables)
        store.load(image_archive, image, image_current, deadline)
        project = root / "project"
        project.mkdir(mode=0o700)
        donor._new_file(
            project / donor._PROJECT_MARKER, b"Synthetic Studio approval project\n"
        )
        path, data = box.create_workspace(box.validate_project(project), "tumbleweed")
        data.update(
            image=image,
            ready=True,
            opencode_version=donor._VERSION,
            devices=[],
            podman_args=[],
        )
        with box.workspace_lock(path):
            # This donor expects one base image throughout the separate seed.
            original, upper = donor._provision(
                store, engine, data, project, binary, digest, deadline, approval=True
            )
            home = Path(engine.profile[2]) / data["home_volume"] / "_data"
            store._volume(data, home, deadline)
            created = donor._inspect(store, "volume", data["home_volume"], deadline)[
                "CreatedAt"
            ]
            migration._generation(created)
            (home / ".local/share").mkdir(parents=True, mode=0o700)
            donor._new_file(
                home / donor._HOME_MARKER, b"Synthetic Studio approval private home\n"
            )
            session = workspace_setup._seed(
                source, binary, project, home, root / "seed", deadline
            )
            _offline_runtime_baseline(
                files, upper, home, data, digest, warm_sdk, donor, deadline
            )
            box.atomic_json(path, data, durable=True)
            stop = workspace_control.capture(path)
        loaded = _preflight_image(handoff, store, context, donor, deadline)
        _require(
            loaded != image
            and _identities(store, deadline)
            == (
                {original},
                {data["home_volume"]},
                {image, loaded},
            )
        )
        (runtime / f"oc-box-live-{os.getuid()}").mkdir(mode=0o700)
        address, lock = owner._native_paths(
            Path(env["OC_BOX_STATE_HOME"]), runtime, data["id"]
        )
        lock_pin = donor._pin(files, lock)
        directories = tuple(
            donor._pin(files, item, directory=True) for item in (project, home)
        )
        marks = tuple(
            donor._pin(files, item)
            for item in (
                project / donor._PROJECT_MARKER,
                project / box.MARKER,
                home / donor._HOME_MARKER,
            )
        )
        original_os = donor._pin(files, upper / donor._OS_MARKER)
        donor._same_mount(engine.root, lock_pin, *directories, *marks, original_os)
        before = donor._history_snapshot(
            home / donor._DB, session, engine.root, deadline
        )
        observed = tuple(workspace_podman._read_pin(pin, 128) for pin in marks)
        _require(
            observed
            == (
                b"Synthetic Studio approval project\n",
                (data["id"] + "\n").encode(),
                b"Synthetic Studio approval private home\n",
            )
        )

        def inspect(*, deadline):
            registration, saved = box.find_workspace(project)
            _require(registration == path and workspace_control.observe(path) == stop)
            for pin in directories:
                pin.recheck()
            _require(durable.lookup(path, data["id"]).status is durable.Status.ABSENT)
            row = donor._inspect(store, "container", data["container"], deadline)
            return saved, row

        saved, row = inspect(deadline=deadline)
        target = owner.StoppedLegacy.bind(box, saved, row)
        _require(
            target.original_id == original
            and target.mounts
            == (
                str(project),
                box.container_project(data),
                str(home),
                data["home"],
            )
        )

        def recheck(*, deadline):
            donor._admit(
                handoff, context, disk_mount, deadline, approval_check=isolation.check
            )
            executables()
            engine.check_store(deadline)
            with donor._released(lock, lock_pin):
                current, stopped = inspect(deadline=deadline)
                _require(current == saved and stopped["State"] == row["State"])
                _require(owner._controller_absent(address))
                _require(
                    not os.path.lexists(path.with_name("native-runtime-guard.json"))
                )
                _require(
                    donor._history_snapshot(
                        home / donor._DB, session, engine.root, deadline
                    )
                    == before
                )
                _require(
                    workspace_podman._read_pin(original_os, 128)
                    == b"fixture OS change\n"
                )
                return owner.StoppedLegacy.bind(box, current, stopped)

        def request(container, endpoint, method, route, body, *, deadline):
            current, row = inspect(deadline=deadline)
            _require(
                container == row["Id"]
                and container != original
                and migration.replacement_matches(current, row)
            )
            return donor._native_request(
                store,
                container,
                session,
                box.container_project(data),
                endpoint,
                method,
                route,
                body,
                deadline=deadline,
            )

        def top(container, *, deadline, maximum):
            current, row = inspect(deadline=deadline)
            _require(
                container == row["Id"] and migration.replacement_matches(current, row)
            )
            raw = store._command(("top", container, "pid", "hpid"), deadline)
            _require(type(maximum) is int and len(raw) <= maximum)
            return raw

        def final(ready, *, deadline):
            with donor._released(lock, lock_pin):
                engine.check_store(deadline)
                saved, stopped = inspect(deadline=deadline)
                containers, volumes, images = _identities(store, deadline)
                store._volume(data, home, deadline)
                _require(
                    donor._inspect(store, "volume", data["home_volume"], deadline)[
                        "CreatedAt"
                    ]
                    == created
                )
                replacement = owner.stopped_replacement_readback(
                    box,
                    target,
                    saved,
                    stopped,
                    containers=containers,
                    volumes=volumes,
                    original_exists_exit=_exists(
                        engine, "container", original, deadline
                    ),
                )
                _require(
                    replacement == ready.container.container
                    and stopped["State"]["StartedAt"] == ready.container.started_at
                )
                _require(
                    images == {image, loaded, ready.container.image}
                    and len(images) == 3
                )
                _require(owner._controller_absent(address))
                _check_os(store, engine, stopped, donor)
                _require(
                    tuple(workspace_podman._read_pin(pin, 128) for pin in marks)
                    == observed
                )
                _require(
                    set(os.listdir(project)) == {donor._PROJECT_MARKER, box.MARKER}
                )
                _require(
                    donor._history_unchanged_after_view(
                        before,
                        donor._history_snapshot(
                            home / donor._DB, session, engine.root, deadline
                        ),
                    )
                )
                engine.recheck()
                image_current()
                isolation.check()
                return replacement

        _require(monotonic() < deadline)
        yield Preparation(
            env,
            target,
            session,
            digest,
            engine,
            isolation,
            recheck,
            inspect,
            request,
            top,
            final,
        )


def _exists(engine, kind, ident, deadline):
    engine.recheck()
    status, raw = workspace_podman._capture_pinned(
        engine.executable,
        ("--remote=false", kind, "exists", "--", ident),
        engine.environment,
        deadline,
        256,
        command_seconds=5,
    )
    _require(not raw and status in (0, 1))
    engine.recheck()
    return status


def _check_os(store, engine, stopped, donor):
    # The sentinel is a leaf in the committed image's newest overlay layer.
    # Never restart or mount the stopped replacement to read it.
    graph = stopped["GraphDriver"]
    upper = Path(graph["Data"]["UpperDir"])
    layers = graph["Data"]["LowerDir"].split(":")
    _require(0 < len(layers) <= 32)
    original = upper
    overlay = Path(engine.profile[0]) / "overlay"
    _require(
        graph["Name"] == "overlay"
        and all(
            path.parent.parent == overlay
            and owner._ID.fullmatch(path.parent.name)
            and path.name == "diff"
            for path in (upper, *map(Path, layers))
        )
        and not os.path.lexists(original / donor._OS_MARKER)
    )
    for layer in layers:
        marker = Path(layer) / donor._OS_MARKER
        if os.path.lexists(marker):
            with ExitStack() as files:
                pin = donor._pin(files, marker)
                donor._same_mount(engine.root, pin)
                _require(workspace_podman._read_pin(pin, 128) == b"fixture OS change\n")
                return
    raise ProvisionRefused()


@dataclass(frozen=True, slots=True, repr=False)
class WarmSDK:
    """An independently reviewed offline normal SDK tree, separate from preflight."""

    fd: int
    digest: str


_SDK_LOCK = "package-lock.json"
_SDK_INSTALLED_LOCK = "node_modules/.package-lock.json"
_SDK_ARCHIVE_MAX = 256 * 1024**2
_SDK_CONTENT_MAX = 192 * 1024**2
_SDK_MEMBERS_MAX = 32768
_SDK_PATH_MAX = 2048
_SDK_PACKAGE_MAX = 256 * 1024
_SDK_LOCK_MAX = 2 * 1024**2
_SDK_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_SDK_PACKAGE_NAME = re.compile(
    r"(?:@[A-Za-z0-9][A-Za-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*"
)
_SDK_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?")
_SDK_INTEGRITY = re.compile(r"sha512-[A-Za-z0-9+/]{86}==")


def sdk_policy_sha256():
    """Identity of the exact candidate SDK security policy used by this case."""
    overrides = sync_config.sdk_security_overrides(workspace_setup._VERSION)
    _require(bool(overrides))
    return hashlib.sha256(
        json.dumps(overrides, sort_keys=True, separators=(",", ":")).encode("ascii")
    ).hexdigest()


def _digest(fd, limit, deadline):
    result = hashlib.sha256()
    offset = 0
    size = os.fstat(fd).st_size
    _require(0 < size <= limit)
    while offset < size:
        _require(monotonic() < deadline)
        part = os.pread(fd, min(size - offset, 1024**2), offset)
        _require(part)
        result.update(part)
        offset += len(part)
    _require(not os.pread(fd, 1, offset))
    return result.hexdigest()


def _offline_runtime_baseline(
    files, upper, home, data, digest, warm_sdk, donor, deadline
):
    # The decline donor installs these exact stock bytes at bin/opencode.
    # Put the same inode into the guarded layout before the actual review.
    # This is the normal workspace runtime, never input to the isolated stage.
    runtime = upper / "opt/oc-box/runtime"
    installed = runtime / "bin/opencode"
    pin = donor._pin(files, installed)
    with open(f"/proc/self/fd/{pin.fd}", "rb") as binary:
        _require(_digest(binary.fileno(), 512 * 1024**2, deadline) == digest)
        pin.recheck()
        leaf = "lib/node_modules/@opencode/cli/bin/opencode.exe"
        target = runtime / leaf
        for path in (runtime, runtime / "bin"):
            _require(path.resolve(strict=True) == path and path.is_dir())
        target.parent.mkdir(parents=True, mode=0o755)
        _require(target.parent.resolve(strict=True) == target.parent)
        installed.rename(target)
        installed.symlink_to("../" + leaf)
        _require(os.path.samestat(target.stat(), os.fstat(pin.fd)))
        _require(_digest(binary.fileno(), 512 * 1024**2, deadline) == digest)

    # Record the exact normal host SDK input with the production helper,
    # then require its checked installed inventory and cache-reuse behavior.
    # This avoids enabling any network for the later resident startup.
    payload = box.config_archive(data)
    config = home / ".config/opencode"
    _require(not sync_config.sync_config(home, payload, donor._VERSION))
    _install_sdk(config, warm_sdk, deadline)
    _require(sync_config.mark_sdk_installed(home, donor._VERSION))
    _require(sync_config.sync_config(home, payload, donor._VERSION))


class _SDKReader(io.RawIOBase):
    """Read the pinned tar without changing the supplier's descriptor offset."""

    def __init__(self, fd, deadline):
        self.fd, self.deadline, self.offset = fd, deadline, 0
        self.size = os.fstat(fd).st_size

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.offset

    def seek(self, offset, whence=os.SEEK_SET):
        if whence == os.SEEK_CUR:
            offset += self.offset
        elif whence == os.SEEK_END:
            offset += self.size
        _require(offset >= 0)
        self.offset = offset
        return offset

    def readinto(self, buffer):
        _require(monotonic() < self.deadline)
        raw = os.pread(self.fd, len(buffer), self.offset)
        _require(monotonic() < self.deadline)
        buffer[: len(raw)] = raw
        self.offset += len(raw)
        return len(raw)


class _SDKTarMember(tarfile.TarInfo):
    def _proc_member(self, archive):
        # Reject extension records before tarfile could read an attacker-sized
        # PAX or GNU metadata body, resolve a link, or apply sparse headers.
        _require(self.type in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE))
        return super()._proc_member(archive)


@contextmanager
def _sdk_archive(sdk, deadline):
    _require(type(sdk) is WarmSDK and owner._ID.fullmatch(sdk.digest))
    info = os.fstat(sdk.fd)
    _require(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o022)
    stamp = studio_approval.file_stamp(info)
    _require(_digest(sdk.fd, _SDK_ARCHIVE_MAX, deadline) == sdk.digest)
    try:
        with (
            io.BufferedReader(_SDKReader(sdk.fd, deadline)) as stream,
            tarfile.open(fileobj=stream, mode="r:", tarinfo=_SDKTarMember) as archive,
        ):
            members = _sdk_archive_members(archive, stream, info.st_size)
            _check_sdk_inventory(archive, members)
            yield archive, members
    except (OSError, tarfile.TarError, ValueError, RecursionError):
        raise ProvisionRefused() from None
    _require(
        monotonic() < deadline and studio_approval.file_stamp(os.fstat(sdk.fd)) == stamp
    )


def _sdk_archive_members(archive, stream, size):
    remaining = _SDK_CONTENT_MAX
    members = {}
    directories = set()
    for member in archive:
        name = member.name
        parts = name.split("/")
        _require(
            len(members) < _SDK_MEMBERS_MAX
            and name not in members
            and 0 < len(name) < _SDK_PATH_MAX
            and all(32 < ord(char) < 127 and char != "\\" for char in name)
            and all(part not in ("", ".", "..") for part in parts)
            and not member.mode & 0o7000
            and (parts[0] == "node_modules" or name == _SDK_LOCK)
        )
        parent = name.rpartition("/")[0]
        while parent and parent not in directories:
            _require(
                len(directories) < _SDK_MEMBERS_MAX
                and (parent not in members or members[parent].isdir())
            )
            directories.add(parent)
            parent = parent.rpartition("/")[0]
        _require(parent not in members or members[parent].isdir())
        if member.isdir():
            _require(parts[0] == "node_modules" and member.size == 0)
        else:
            _require(0 <= member.size <= remaining and name not in directories)
            remaining -= member.size
        members[name] = member
    # tarfile stops at the first zero block (or an invalid subsequent header).
    # Read the remainder explicitly so an appended archive or junk cannot hide.
    _require(
        size % tarfile.BLOCKSIZE == 0 and size - archive.offset >= 2 * tarfile.BLOCKSIZE
    )
    stream.seek(archive.offset)
    while chunk := stream.read(1024**2):
        _require(not any(chunk))
    return members


@dataclass(frozen=True, slots=True)
class _SDKInventoryFile:
    """The read_text interface used by the candidate's SDK lock verifier."""

    archive: tarfile.TarFile
    member: tarfile.TarInfo

    def read_text(self):
        with self.archive.extractfile(self.member) as source:
            raw = source.read(self.member.size + 1)
            _require(len(raw) == self.member.size)
            return raw.decode("utf-8")


def _sdk_metadata(archive, members, name, maximum):
    member = members.get(name)
    _require(member is not None and member.isfile() and 0 < member.size <= maximum)
    return _SDKInventoryFile(archive, member)


def _sdk_lock(archive, members, name):
    lock = _sdk_metadata(archive, members, name, _SDK_LOCK_MAX)
    # Reject duplicate keys and non-finite constants before the candidate's
    # path-based parser applies its own version and security-range policy.
    workspace_podman._json(lock.read_text())
    packages = sync_config.sdk_lock_packages(lock, workspace_setup._VERSION)
    _require(packages is not None and len(packages) <= _SDK_MEMBERS_MAX)
    _require(
        packages[f"node_modules/{sync_config.V2_PLUGIN_PACKAGE}"].get(
            "name", sync_config.V2_PLUGIN_PACKAGE
        )
        == sync_config.V2_PLUGIN_PACKAGE
    )
    for location, package in packages.items():
        if not location and name == _SDK_LOCK:
            _require(
                package.get("dependencies")
                == {sync_config.V2_PLUGIN_PACKAGE: workspace_setup._VERSION}
                and not any(
                    package.get(key)
                    for key in (
                        "devDependencies",
                        "optionalDependencies",
                        "peerDependencies",
                        "workspaces",
                    )
                )
            )
            continue
        parts = location.split("/")
        _require(0 < len(location) < _SDK_PATH_MAX)
        index = 0
        while index < len(parts):
            _require(parts[index] == "node_modules" and index + 1 < len(parts))
            component = parts[index + 1]
            index += 2
            if component.startswith("@"):
                _require(_SDK_NAME.fullmatch(component[1:]) and index < len(parts))
                component = parts[index]
                index += 1
            _require(_SDK_NAME.fullmatch(component) and component != "node_modules")
        _require(
            type(package.get("version")) is str
            and _SDK_VERSION.fullmatch(package["version"])
            and not package.get("link")
        )
        origin, integrity = package.get("resolved"), package.get("integrity")
        _require(
            type(origin) is str
            and type(integrity) is str
            and _SDK_INTEGRITY.fullmatch(integrity)
        )
        url = urlsplit(origin)
        _require(
            url.scheme == "https"
            and url.netloc == "registry.npmjs.org"
            and url.path.startswith("/")
            and url.path.endswith(".tgz")
            and not url.query
            and not url.fragment
        )
    _require(name != _SDK_LOCK or "" in packages)
    return packages


def _check_sdk_inventory(archive, members):
    locked = _sdk_lock(archive, members, _SDK_LOCK)
    installed = _sdk_lock(archive, members, _SDK_INSTALLED_LOCK)
    package_directories = set()
    for location, entry in installed.items():
        _require(
            location in locked
            and all(
                locked[location].get(field) == entry.get(field)
                for field in ("version", "resolved", "integrity")
            )
        )
        name = location + "/package.json"
        package = workspace_podman._json(
            _sdk_metadata(archive, members, name, _SDK_PACKAGE_MAX).read_text()
        )
        expected_name = locked[location].get(
            "name", location.rsplit("node_modules/", 1)[-1]
        )
        _require(
            type(package) is dict
            and package.get("version") == entry["version"]
            and type(expected_name) is str
            and _SDK_PACKAGE_NAME.fullmatch(expected_name)
            and package.get("name") == expected_name
            and entry.get("name", expected_name) == expected_name
        )
        for parent in PurePosixPath(location).parents:
            # A nested node_modules belongs to an installed package. The tar
            # can imply that package directory without listing it explicitly.
            if parent.name == "node_modules" and parent.parent != PurePosixPath("."):
                _require(parent.parent.as_posix() in installed)
            package_directories.add(parent.as_posix())
            _require(len(package_directories) <= _SDK_MEMBERS_MAX)
    for location, entry in locked.items():
        if location and location not in installed:
            _require(
                entry.get("optional") is True
                and location not in members
                and location not in package_directories
            )
    for name in members:
        if name in (_SDK_LOCK, _SDK_INSTALLED_LOCK):
            continue
        if members[name].isdir() and (name in package_directories or name in installed):
            continue
        parts = name.split("/")
        # Everything below node_modules must belong to an inventoried package;
        # for nested dependencies use the innermost node_modules directory.
        package = len(parts) - parts[::-1].index("node_modules")
        _require(
            package < len(parts)
            and "/".join(
                parts[: package + (2 if parts[package].startswith("@") else 1)]
            )
            in installed
        )


def validate_sdk_archive(sdk, deadline):
    """Validate a pinned archive in memory, without materializing an SDK."""
    with _sdk_archive(sdk, deadline):
        pass


def _install_sdk(config, sdk, deadline):
    """Copy only the same validated relative members into the private tree."""
    with _sdk_archive(sdk, deadline) as (archive, members):
        for name, member in members.items():
            path = config.joinpath(*name.split("/"))
            if member.isdir():
                path.mkdir(mode=0o700, parents=True, exist_ok=True)
                continue
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with archive.extractfile(member) as source, path.open("xb") as destination:
                shutil.copyfileobj(source, destination, length=1024**2)
                _require(destination.tell() == member.size and monotonic() < deadline)
            path.chmod(0o700 if member.mode & 0o111 else 0o600)
    _require(sync_config.sdk_modules_match(config, workspace_setup._VERSION))

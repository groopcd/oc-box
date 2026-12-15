"""Prepare one original stopped workspace for an admitted stock Send case.

The case worker owns the fresh desktop account, installation and guest. Keep
this context through both installed foregrounds. A refused attempt retains its
files and resources; neither this helper nor its exit path removes or force
stops anything in the store.
"""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from hashlib import sha256
import math
import os
from pathlib import Path
import re
import signal
import stat
import sys
import tarfile
from threading import active_count, current_thread, main_thread
from time import monotonic, sleep
from typing import Callable
from unittest.mock import patch

from oc_box import entrypoint_migration, history_overlap_engine, history_reader
from oc_box import history_recovery, opencode_v2_io as native, workspace_podman
from oc_box import oc_box as box
from oc_box import workspace_control
from oc_box import web_studio_guest_durable_fence as fence
from oc_box import web_studio_guest_host_history as host_history
from oc_box import web_studio_guest_passive_stop as passive
from oc_box import web_studio_guest_prepared_profile as prepared

from . import provider_profile as profile
from . import stock_browser
from . import stock_store as stock


_DONOR = "tools/run_studio_read_only_podman.py"
_NATIVE = "/opt/oc-box/runtime/bin/opencode"
_VERSION = "2.4.1"
_HEX = re.compile(r"[a-f0-9]{64}")
_MIB = 1024**2
_REFUSAL = "Studio stopped Send workspace was not verified."


class WorkspaceSetupRefused(ValueError):
    """Fixed diagnostic for private setup evidence."""


def _require(ok):
    if not ok:
        raise WorkspaceSetupRefused(_REFUSAL)


def _until(deadline, seconds):
    now = monotonic()
    _require(now < deadline)
    return min(deadline, now + seconds)


def _admit(handoff, browser, disk_mount):
    # This file and all oc_box/ modules must come from the sealed candidate
    # import scope, never from an ordinary checkout or an installed CLI command.
    (loader,) = sys.meta_path
    _require(
        loader is __spec__.loader
        and __name__ in loader.fixtures
        and loader.handoff is handoff
        and handoff.profile
        in ("studio-workspace-only-v2", "studio-workspace-only-v2-brave")
        and current_thread() is main_thread()
        and active_count() == 1
        and os.getppid() == handoff.parent
        and browser in stock._ACCOUNTS
        and box.PACKAGE == handoff.site / "oc_box"
        and disk_mount(handoff.args.batch) == handoff.mount
        and handoff.recheck_inputs() == handoff.site
    )
    handoff.prerequisite._host_guard()
    case = handoff.args.batch / "send-workspace"
    registry = case / "registry"
    _require(
        os.environ.get("OC_BOX_STATE_HOME") == str(registry)
        and box.state_root() == registry
        and not os.path.lexists(case)
    )
    runner, args = handoff.runner, handoff.args
    git = handoff.source_git()
    donor, _ = runner.companion(args.source / _DONOR, git, args.source)
    return case, donor


@contextmanager
def _offline_image(handoff, donor, deadline):
    """Bind the singleton OCI config ID and load through the same file descriptor."""
    path = handoff.args.image_archive
    runner = handoff.runner
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
    with os.fdopen(os.open(path, flags), "rb", buffering=0) as stream:
        info = os.fstat(stream.fileno())
        stamp = runner.stamp(info)

        def recheck():
            _require(stamp == runner.stamp(os.fstat(stream.fileno())))
            _require(stamp == runner.stamp(path.lstat()))

        _require(
            stat.S_ISREG(info.st_mode)
            and stat.S_IMODE(info.st_mode) == 0o400
            and info.st_uid == os.getuid()
            and info.st_nlink == 1
            and 0 < info.st_size <= 4096 * _MIB
        )
        recheck()
        digest, remaining = sha256(), info.st_size
        while remaining:
            _until(deadline, 1)
            chunk = stream.read(min(_MIB, remaining))
            _require(chunk)
            digest.update(chunk)
            remaining -= len(chunk)
        _require(
            not stream.read(1)
            and digest.hexdigest() == handoff.receipt["image_archive_sha256"]
        )
        recheck()
        # The admitted archive SHA covers all layer bytes. Use the same
        # platform, manifest and config checks as the read-only fixture.
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r") as archive:

            def metadata(name):
                entry = archive.getmember(name)
                _require(entry.isfile() and 0 < entry.size <= 64 * 1024)
                with archive.extractfile(entry) as source:
                    return workspace_podman._json(source.read())

            (entry,) = metadata("index.json")["manifests"]
            manifest = entry["digest"].removeprefix("sha256:")
            _require(
                entry["digest"] == "sha256:" + manifest and _HEX.fullmatch(manifest)
            )
            config = metadata("blobs/sha256/" + manifest)["config"]["digest"]
            image = config.removeprefix("sha256:")
            _require(config == "sha256:" + image and _HEX.fullmatch(image))
        donor.check_oci(f"/proc/{os.getpid()}/fd/{stream.fileno()}", manifest, image)
        stream.seek(0)
        recheck()
        yield stream, image, recheck


def _require_engine(engine, proof, digest):
    # The empty-store verifier retains its own pins. Require the mutating
    # transport to use the same default selection and the same three roots.
    environment = entrypoint_migration.engine_environment(box)
    home = Path(environment["HOME"])
    graph = home / ".local/share/containers/storage"
    paths = (
        graph,
        Path(environment["XDG_RUNTIME_DIR"]) / "containers",
        graph / "volumes",
    )
    _require(
        type(proof) is stock.StockStoreProof
        and proof._uid == os.getuid()
        and dict(engine.environment) == environment
        and engine.executable.path == stock._PODMAN
        and engine.profile == tuple(map(str, paths))
        and tuple(pin.path for pin in engine._roots) == engine.profile
        and all(pin.stamp[:2] in proof._directories for pin in engine._roots)
    )
    stock._check_binary(engine.executable, digest)


class _CaseStore:
    def __init__(self, handoff, engine, recheck):
        self._handoff, self._engine, self._recheck = handoff, engine, recheck

    def check(self, deadline):
        _until(deadline, 1)
        _require(
            current_thread() is main_thread() and os.getppid() == self._handoff.parent
        )
        self._handoff.prerequisite._host_guard()
        self._recheck()
        self._engine.recheck()

    def _command(self, args, deadline, *, seconds=25, stdin=None):
        self.check(deadline)
        status, output = workspace_podman._capture_pinned(
            self._engine.executable,
            ("--remote=false", *args),
            self._engine.environment,
            deadline,
            _MIB,
            command_seconds=seconds,
            **({"stdin": stdin} if stdin is not None else {}),
        )
        self.check(deadline)
        _require(status == 0)
        return output

    def inventory(self, expected, deadline):
        for args, name in zip(stock._INVENTORIES, expected, strict=True):
            names = () if name is None else (name,) if type(name) is str else name
            output = self._command(args, deadline).decode("ascii")
            rows = output.splitlines()
            if args[0] == "image":
                rows = [row.removeprefix("sha256:") for row in rows]
            _require(
                (not output or output.endswith("\n"))
                and len(rows) == len(names)
                and set(rows) == set(names)
            )

    def load(self, stream, image, recheck_image, deadline):
        self.inventory((None, None, None), deadline)
        recheck_image()
        self._command(("load",), deadline, seconds=300, stdin=stream)
        recheck_image()
        (row,) = workspace_podman._json(
            self._command(("image", "inspect", "--", image), deadline)
        )
        _require(
            row["Id"].removeprefix("sha256:") == image
            and row["Architecture"] == "amd64"
            and row["Os"] == "linux"
        )
        target_tag = box.DISTROS["tumbleweed"][0]
        self._command(("tag", image, target_tag), deadline)
        for existing in row.get("RepoTags") or ():
            if existing != target_tag:
                self._command(("untag", image, existing), deadline)
        self.inventory((None, None, image), deadline)

    def _inspect(self, data, container, deadline):
        (row,) = workspace_podman._json(
            self._command(("container", "inspect", "--", container), deadline)
        )
        host, network = row["HostConfig"], row["NetworkSettings"]
        _require(
            row["Id"] == container
            and row["Name"] == data["container"]
            and row["Image"].removeprefix("sha256:") == data["image"]
            and len(row["Mounts"]) == 2
            and all(mount["RW"] is True for mount in row["Mounts"])
            and host["Init"] is True
            and host["Privileged"] is False
            and host["NetworkMode"] == "none"
            and host["PublishAllPorts"] is False
            and host.get("PortBindings") in (None, {})
            and network["Ports"] in (None, {})
            and not any(
                host.get(key) for key in ("AutoRemove", "Devices", "VolumesFrom")
            )
        )
        return row, history_recovery.passive_workspace_mounts(box, data, row)

    def _volume(self, data, home, deadline):
        volume = data["home_volume"]
        (row,) = workspace_podman._json(
            self._command(("volume", "inspect", "--", volume), deadline)
        )
        _require(
            row["Name"] == volume
            and row["Driver"] == "local"
            and row["Mountpoint"] == str(home)
            and type(row["MountCount"]) is int
            and row["MountCount"] == 0
            and row["Labels"][box.LABEL] == data["id"]
            and not row["Options"]
        )

    def provision(self, stack, data, project, binary, digest, deadline):
        # Follow the passive create/first-start portion of the read-only donor.
        # Its public setup also seeds another profile and host mirror, so it
        # cannot be called for this Send profile.
        volume = data["home_volume"]
        output = self._command(
            ("volume", "create", "--label", f"{box.LABEL}={data['id']}", volume),
            deadline,
        )
        _require(output == (volume + "\n").encode("ascii"))
        args = list(box.container_create_args(data, project))
        args[args.index("--pull=missing")] = "--pull=never"
        network = next(i for i, arg in enumerate(args) if arg.startswith("--network="))
        _require(args[network + 1] == "--add-host")
        args[network : network + 3] = [
            "--network=none",
            "--restart=no",
            "--http-proxy=false",
            "--env-host=false",
            "--unsetenv-all",
            "--no-healthcheck",
            "--image-volume=ignore",
        ]
        container = self._command(args, deadline, seconds=90).decode("ascii").strip()
        _require(_HEX.fullmatch(container))
        home = Path(self._engine.profile[2]) / volume / "_data"
        initial, mounts = self._inspect(data, container, deadline)
        _require(
            mounts == (str(project), str(project), str(home), data["home"])
            and initial["State"]["Status"] in ("created", "configured")
            and initial["State"]["Running"] is False
            and initial["State"]["Pid"] == 0
        )
        self._volume(data, home, deadline)
        uid = os.getuid()
        home_pin = workspace_podman._pin(
            stack, str(home), uid, owner=uid, directory=True
        )
        self.inventory((container, volume, data["image"]), deadline)
        with passive.qualified_catatonit(deadline=_until(deadline, 2)) as (
            _,
            _,
            approved,
            helper,
        ):
            self._command(("start", "--", container), deadline, seconds=45)
            running, current_mounts = self._inspect(data, container, deadline)
            _require(
                history_recovery.verified_container_state(running, running=True)
                and current_mounts == mounts
                and running["State"]["StartedAt"] != initial["State"]["StartedAt"]
            )
            with ExitStack() as lifetime:
                init = passive.hold_running_init(
                    lifetime,
                    box,
                    data,
                    container_id=container,
                    started_at=running["State"]["StartedAt"],
                    expected_mounts=mounts,
                    prefix=(self._engine.command_path(), "--remote=false"),
                    env=self._engine.environment,
                    deadline=_until(deadline, 10),
                    approved_init=approved,
                )
                self._install_native(container, binary, digest, deadline)
                for directory in (mounts[1], mounts[3]):
                    self._exec(
                        container,
                        deadline,
                        "/bin/sh",
                        "-ec",
                        passive._ACCESS,
                        "fixture",
                        directory,
                    )
                observed, current_mounts = self._inspect(data, container, deadline)
                _require(
                    current_mounts == mounts
                    and helper()
                    and observed["State"] == running["State"]
                )
                self.check(deadline)
                init.current()
                signal.pidfd_send_signal(init._pidfd, signal.SIGTERM)
                until = _until(deadline, 20)
                init.wait(current=self.check, deadline=until)
                while True:
                    stopped, current_mounts = self._inspect(data, container, until)
                    _require(
                        current_mounts == mounts
                        and stopped["State"]["StartedAt"]
                        == running["State"]["StartedAt"]
                    )
                    if history_recovery.verified_container_state(
                        stopped, running=False
                    ):
                        break
                    sleep(0.05)
        _require(
            stopped["State"]["OOMKilled"] is False
            and type(stopped["State"]["ExitCode"]) is int
            and stopped["State"]["ExitCode"] in (0, 143)
            and entrypoint_migration._generation(stopped["State"]["FinishedAt"])
            >= entrypoint_migration._generation(stopped["State"]["StartedAt"])
            and stopped["State"]["FinishedAt"] != stopped["State"]["StartedAt"]
        )
        self._volume(data, home, deadline)
        home_pin.recheck()
        _require(not any(home.iterdir()))
        return container, home, home_pin, mounts, stopped["State"]

    def _exec(self, container, deadline, *args, stdin=None):
        flags = ("--interactive",) if stdin is not None else ()
        return self._command(
            ("exec", *flags, "--workdir", "/", container, *args), deadline, stdin=stdin
        )

    def _install_native(self, container, binary, digest, deadline):
        # Stream the pinned bytes to the fixed new path, with no symlink or
        # overwrite at the target. Stock --version is isolated from model state.
        with open(binary, "rb") as stream:
            self._exec(
                container,
                deadline,
                "/bin/sh",
                "-ec",
                "test -x /usr/bin/python3 || "
                "{ test ! -e /usr/bin/python3 && test ! -L /usr/bin/python3 "
                "&& test -x /usr/local/bin/python3 && /bin/ln -s /usr/local/bin/python3 /usr/bin/python3; }; "
                """/usr/bin/python3 -I -S -B -c 'import fcntl, os, sqlite3; assert hasattr(os, "pidfd_open")'; """
                "test ! -e /etc/opencode && test ! -L /etc/opencode; "
                'test ! -e "$1" && test ! -L "$1"; /bin/mkdir -p /opt/oc-box/runtime/bin; '
                'umask 077; set -C; /bin/cat > "$1"; /bin/chmod 500 "$1"',
                "fixture",
                _NATIVE,
                stdin=stream,
            )
        _require(
            self._exec(container, deadline, "/usr/bin/sha256sum", _NATIVE)
            == f"{digest}  {_NATIVE}\n".encode("ascii")
        )
        version = self._exec(
            container,
            deadline,
            "/usr/bin/env",
            "-i",
            "PATH=/usr/bin",
            "HOME=/tmp",
            _NATIVE,
            "--version",
        )
        _require(version in (b"2.4.1\n", b"opencode v2.4.1\n"))


def _seed(donor, binary, project, home, scratch, deadline):
    """Import and read back the exact fixture root in the mounted home only."""
    scratch.mkdir(mode=0o700)
    for subdir in ("config", "cache", "state", "run"):
        (scratch / subdir).mkdir(mode=0o700)
    source = home / ".local/share"
    _require(not any(source.iterdir()))
    env = history_reader.fence_environment(
        {
            "HOME": str(scratch),
            "PATH": "/usr/bin",
            "LANG": "C.UTF-8",
            "TMPDIR": str(scratch),
            "OPENCODE_TEST_HOME": str(scratch),
            "XDG_CONFIG_HOME": str(scratch / "config"),
            "XDG_DATA_HOME": str(source),
            "XDG_CACHE_HOME": str(scratch / "cache"),
            "XDG_STATE_HOME": str(scratch / "state"),
            "XDG_RUNTIME_DIR": str(scratch / "run"),
            "OPENCODE_DB": prepared._DB,
        },
        version=_VERSION,
    )
    history_reader._check_system_config()
    history_reader._check_24_host_service(_until(deadline, 2))
    result = {}
    with (
        donor.contextmanager_chdir(project),
        patch.dict(os.environ, env, clear=True),
        native.server(
            binary,
            exact_history_source=True,
            exit_info=result,
            startup_deadline=_until(deadline, 25),
        ) as request,
    ):
        executable = native._source_stat_identity(os.stat(binary))
        native._history_source_24_identity(
            request, _VERSION, binary, executable, deadline
        )

        def get(route):
            return request("GET", route, deadline=_until(deadline, 10), max_body=8192)

        location = get("/api/location")
        selected = location["project"]
        _require(
            location["directory"]
            == selected["directory"]
            == selected["canonical"]
            == str(project)
        )
        planned = profile.planned_seed(str(project), selected["id"])
        root = planned["info"]["id"]
        inventory = "/api/session?limit=2"
        _require(get(inventory)["data"] == [])
        response = request(
            "POST",
            "/api/experimental/session/import",
            planned,
            deadline=_until(deadline, 10),
            max_body=8192,
        )
        _require(response["data"]["id"] == root)
        (row,) = get(inventory)["data"]
        detail = get(f"/api/session/{root}")["data"]
        export = get(f"/api/experimental/session/{root}/export")["data"]
        host_history._verify_archive(
            planned, export, project, equal=host_history._exact_json
        )
        _require(
            row["id"] == root
            and row["projectID"] == selected["id"]
            and export["info"]["projectID"] == selected["id"]
            and all(
                host_history._exact_json(detail.get(key), planned["info"][key])
                for key in ("id", "projectID", "title", "agent", "model", "location")
            )
            and not {"parentID", "permissions", "fork", "revert"}.intersection(detail)
        )
        native._history_source_24_identity(
            request, _VERSION, binary, executable, deadline
        )
    _require(result == {"code": 0, "forced": False})
    return root


@dataclass(frozen=True, repr=False)
class PreparedSendWorkspace:
    store: stock.StockStoreProof
    path: Path
    workspace_id: str
    container_id: str
    root: str
    staged: profile._StagedProfile
    _verify: Callable
    _adopt_restore: Callable
    mounts: tuple = ()
    _manager_seed: Callable | None = None

    def require_initial(self, *, deadline):
        """Check the original seed and untouched passive generation before primary."""
        self._verify(deadline, initial=True)

    def require_stopped(self, *, deadline):
        """Recheck retained exact resources, separately from owner exit evidence."""
        self._verify(deadline, initial=False)

    @property
    def has_archived_tree(self):
        """True only after manager archived-tree staging completed cleanly."""
        return self._manager_seed is not None and self._manager_seed.completed()

    def require_session_backup_seed(self, *, initial, deadline):
        """Allow session-backup seeding on untouched or cleanly manager-staged setups."""
        if self._manager_seed is not None:
            _require(not self._manager_seed.failed())
        self._verify(deadline, initial=initial)

    def adopt_archive_restore(self, restore_witness, *, deadline):
        """Record only the independently verified, still-stopped archive addition."""
        self._adopt_restore(self, restore_witness, deadline)


def admit_manager_seed(handoff, original):
    """Check the still-open sealed disposable case before a manager seed write."""
    loader = __spec__.loader
    batch = handoff.args.batch
    case = batch / "send-workspace"
    registry = case / "registry"
    _require(
        sys.meta_path == [loader]
        and __name__ in loader.fixtures
        and loader.handoff is handoff
        and handoff.profile
        in ("studio-workspace-only-v2", "studio-workspace-only-v2-brave")
        and current_thread() is main_thread()
        and active_count() == 1
        and os.getppid() == handoff.parent
        and box.PACKAGE == handoff.site / "oc_box"
        and handoff.recheck_inputs() == handoff.site
        and __package__ + ".manager_archived_tree_stage" in loader.fixtures
        and type(original) is PreparedSendWorkspace
        and type(original.store) is stock.StockStoreProof
        and type(original.staged) is profile._StagedProfile
        and original.staged._unused_case
        and original.staged._workspace == original.workspace_id
        and original.path
        == registry / "workspaces" / original.workspace_id / "workspace.json"
        and original.staged._paths[0] == str(case / "project")
        and box.state_root() == registry
        and os.environ.get("OC_BOX_STATE_HOME") == str(registry)
    )
    handoff.prerequisite._host_guard()


@contextmanager
def prepare_send_workspace(
    handoff,
    browser,
    *,
    disk_mount,
    deadline,
    expected_store_sha256=None,
    retain_unverified=None,
    cleanup_deadline=None,
):
    """Yield the staged inputs for InstalledSendCase.

    The dedicated worker must select its real case-account environment before
    loading this helper. The worker separately owns any fresh host archive
    destination needed by the installed foreground.
    """
    with ExitStack() as stack:
        try:
            _require(type(deadline) in (float, int) and math.isfinite(deadline))
            _require(
                cleanup_deadline is None
                or (
                    type(cleanup_deadline) in (float, int)
                    and deadline <= cleanup_deadline < float("inf")
                )
            )
            _until(deadline, 1)
            case, donor = _admit(handoff, browser, disk_mount)
            receipt = handoff.receipt
            archive, image, recheck_image = stack.enter_context(
                _offline_image(handoff, donor, deadline)
            )
            digest = receipt["native_sha256"]
            path = handoff.args.opencode_v2
            _require(handoff.prerequisite._native_digest(path) == digest)
            binary, recheck_binary = stack.enter_context(
                native._pinned_history_source_binary(path, digest, deadline)
            )
            proof, recheck = stack.enter_context(
                stock.verify_empty_stock_case(
                    browser,
                    podman_sha256=receipt["podman_executable_sha256"],
                    disk_mount=disk_mount,
                )
            )
            _require(
                proof.browser == browser
                and (
                    expected_store_sha256 is None
                    or proof.store_sha256 == expected_store_sha256
                )
            )
            engine = stack.enter_context(
                history_overlap_engine.pin_local_witness_engine(
                    entrypoint_migration.engine_environment(box)
                )
            )
            _require_engine(engine, proof, receipt["podman_executable_sha256"])
            if retain_unverified is not None:
                stock_browser.verify_reviewed_inputs(
                    {
                        name: (
                            getattr(handoff.args, name),
                            receipt["browsers"][name]["executable_sha256"],
                        )
                        for name in ("brave", "firefox")
                        if name in receipt["browsers"]
                    },
                    deadline=_until(deadline, 20),
                )
            case.mkdir(mode=0o700)  # A failed or previous attempt is never reused.
            _require(disk_mount(case) == handoff.mount)
            store = _CaseStore(handoff, engine, recheck)
            store.load(archive, image, recheck_image, deadline)

            project = case / "project"
            project.mkdir(mode=0o700)
            with (project / "fixture.txt").open("x", encoding="ascii") as stream:
                stream.write("Synthetic Studio workspace\n")
            path, original = box.create_workspace(
                box.validate_project(project), "tumbleweed"
            )
            data = {**original, "image": image, "opencode_version": _VERSION}
            with box.workspace_lock(path):
                _require(box.find_workspace(project) == (path, original))
                recheck_binary()
                container, home, home_pin, mounts, stopped = store.provision(
                    stack, data, project, binary, digest, deadline
                )
                for relative in (
                    ".config/opencode",
                    ".local/share",
                    ".local/state/opencode",
                    ".cache",
                ):
                    (home / relative).mkdir(parents=True, mode=0o700)
                root = _seed(
                    donor, binary, project, home, case / "source-seed", deadline
                )
                recheck_binary()
                home_pin.recheck()
                staged = stack.enter_context(
                    profile.stage_profile(
                        project,
                        home,
                        workspace_id=data["id"],
                        image_id=image,
                        deadline=_until(deadline, 10),
                    )
                )
                binding = staged.binding()
                pins = stack.enter_context(
                    prepared.pin(str(project), str(home), deadline=_until(deadline, 10))
                )
                baseline = prepared._snapshot_sqlite(pins, _until(deadline, 10)).digests
                expected_stop_token = None
                extra = None
                manager_seed_attempted = manager_seed_failed = False
                active_manager_seed = None

                def verify(
                    deadline,
                    *,
                    initial,
                    registration=None,
                    addition=None,
                    completed_manager_seed=None,
                ):
                    try:
                        _require(
                            not initial
                            or not manager_seed_failed
                            or (
                                active_manager_seed is not None
                                and completed_manager_seed is active_manager_seed
                            )
                        )
                        expected = data if registration is None else registration
                        row, current_mounts = store._inspect(data, container, deadline)
                        _require(
                            box.find_workspace(project) == (path, expected)
                            and fence.lookup(path, data["id"]).status
                            is fence.Status.ABSENT
                            and history_recovery.verified_container_state(
                                row, running=False
                            )
                            and current_mounts == mounts
                        )
                        home_pin.recheck()
                        store._volume(data, home, deadline)
                        additional = extra if addition is None else addition
                        if additional is None:
                            inventory = container, data["home_volume"], image
                        else:
                            new_id, new_home = additional._workspace_addition(
                                store, deadline
                            )
                            inventory = (
                                (container, new_id),
                                (data["home_volume"], new_home),
                                image,
                            )
                        store.inventory(inventory, deadline)
                        with profile.pin_staged_profile(
                            project,
                            home,
                            workspace_id=data["id"],
                            image_id=image,
                            expected=binding,
                            deadline=_until(deadline, 10),
                        ):
                            _require(staged.binding() == binding)
                        stop_intent = workspace_control.observe(path)
                        if initial:
                            _require(
                                row["State"] == stopped
                                and stop_intent == expected_stop_token
                                and (
                                    expected_stop_token is None
                                    or workspace_control.unchanged(
                                        path, expected_stop_token
                                    )
                                    is True
                                )
                                and not os.path.lexists(
                                    path.with_name("sessions-v2.json")
                                )
                                and initial_history_current(deadline)
                            )
                    except Exception:
                        raise WorkspaceSetupRefused(_REFUSAL) from None

                def initial_history_current(deadline):
                    bound = _until(deadline, 10)
                    if not manager_seed_attempted:
                        return (
                            prepared._snapshot_sqlite(pins, bound).digests == baseline
                        )
                    pins.check_roots(bound)
                    with pins.reopen(deadline=bound) as current:
                        _require(
                            current.evidence.roots[:2] == pins.evidence.roots[:2]
                            and current._mounts == pins._mounts
                            and current.evidence.database[:2]
                            == pins.evidence.database[:2]
                        )
                        return (
                            prepared._snapshot_sqlite(current, bound).digests
                            == baseline
                        )

                verify(deadline, initial=True, registration=original)
                data["ready"] = True
                box.atomic_json(path, data, durable=True)
                _require(box.find_workspace(project) == (path, data))

            def manager_seed(original, stage, deadline):
                nonlocal \
                    baseline, \
                    expected_stop_token, \
                    manager_seed_attempted, \
                    manager_seed_failed, \
                    active_manager_seed
                from .manager_archived_tree_stage import _ArchivedInspection

                _require(
                    original is setup
                    and not manager_seed_attempted
                    and extra is None
                    and type(stage) is _ArchivedInspection
                    and stage.original is original
                    and stage.handoff is handoff
                    and stage.deadline == deadline
                )
                with box.workspace_lock(path):
                    # Bind the exact stage to this lock and the untouched
                    # initial workspace before the mutation latch closes
                    # ordinary initial admission.
                    stage.admit()
                    manager_seed_attempted = manager_seed_failed = True
                    active_manager_seed = stage
                    try:
                        stop_token = stage.capture_stop()
                        result = stage.run()
                        captured = stage.verify_stopped_metadata()
                        _require(
                            workspace_control.unchanged(path, stop_token) is True
                            and not os.path.lexists(path.with_name("sessions-v2.json"))
                        )
                        baseline = captured
                        expected_stop_token = stop_token
                        verify(deadline, initial=True, completed_manager_seed=stage)
                        manager_seed_failed = False
                        return result
                    finally:
                        active_manager_seed = None

            def enrollment_is_current(stage):
                return (
                    active_manager_seed is stage
                    and setup._manager_seed is manager_seed
                    and manager_seed_attempted
                    and manager_seed_failed
                )

            manager_seed.enrollment_is_current = enrollment_is_current
            manager_seed.attempted = lambda: manager_seed_attempted
            manager_seed.completed = lambda: (
                manager_seed_attempted
                and not manager_seed_failed
                and active_manager_seed is None
            )
            manager_seed.failed = lambda: (
                manager_seed_attempted
                and (manager_seed_failed or active_manager_seed is not None)
            )

            def adopt_restore(original, witness, deadline):
                nonlocal extra
                # Deferred import: ordinary Send setup never needs archive code.
                from .archive_workspace_restore import _RestoreWitness

                _require(
                    extra is None
                    and type(witness) is _RestoreWitness
                    and witness.source._original is original
                    and witness.source.store is proof
                    and witness.source.container_id == container
                )
                verify(deadline, initial=False, addition=witness)
                extra = witness

            setup = PreparedSendWorkspace(
                proof,
                path,
                data["id"],
                container,
                root,
                staged,
                verify,
                adopt_restore,
                mounts=mounts,
                _manager_seed=manager_seed,
            )
        except Exception:
            raise WorkspaceSetupRefused(_REFUSAL) from None
        try:
            yield setup
        finally:
            try:
                setup.require_stopped(
                    deadline=deadline if cleanup_deadline is None else cleanup_deadline
                )
            except (Exception, KeyboardInterrupt):
                if retain_unverified is not None:
                    retain_unverified()
                raise

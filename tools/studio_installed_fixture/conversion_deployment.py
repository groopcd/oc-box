"""Root-only placement for one conversion-approve case on a disposable guest.

The ordered carrier supplies the already measured guest and opened private
topology. Only this case's checked spawn callback receives the three anonymous
descriptor loans. There is no executable entry point or environment fallback.
"""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
from time import monotonic_ns
from uuid import UUID

from oc_box import entrypoint_migration as migration
from oc_box import native_preflight, studio_approval as protocol, workspace_podman
from oc_box import oc_box as box
from oc_box import web_studio_guest_passive_stop as passive

from . import conversion_case_supervisor as supervisor
from . import conversion_carrier as carrier
from . import conversion_decline as donor
from . import conversion_guest_io as guest
from . import conversion_lifecycle_trace as trace
from . import conversion_lifecycle_witness as witness
from . import conversion_owner as owner
from . import conversion_registry_fence as registry
from . import conversion_registry_link as link
from . import conversion_stage_egress as egress


@dataclass(frozen=True, slots=True, repr=False)
class Measurements:
    """Independent deployment pins, outside the exercise's writable store."""

    interpreter: str
    ip: str
    nft: str
    catatonit: str
    preflight_python: str
    warm_sdk: str

    def __post_init__(self):
        protocol.require(
            all(
                type(value) is str and owner._ID.fullmatch(value)
                for value in (
                    self.interpreter,
                    self.ip,
                    self.nft,
                    self.catatonit,
                    self.preflight_python,
                    self.warm_sdk,
                )
            )
        )


@dataclass(frozen=True, slots=True, repr=False)
class CompletedApproval:
    """Returned only after both the ordered waits and private scope cleanup."""

    ordered_result: object
    cutoff_ns: int


@dataclass(frozen=True, slots=True, repr=False)
class _ApprovedDeployment:
    topology: link.Topology
    measurements: Measurements
    sdk_fd: int
    deadline_ns: int


@contextmanager
def sealed_inputs(
    record_fd,
    *,
    expected_sha256,
    boot,
    source_commit,
    runner_commit,
    namespace_fds,
    sdk_fd,
    interpreter_sha256,
    deadline_ns,
):
    """Check a sealed record against the external guest authority's digest.

    The embedding supplies the independently authenticated digest and retains
    the live namespaces. Sealing alone does not establish that provenance.
    """
    registry._require_guest_root()
    protocol.Wire.remaining(deadline_ns)
    fds = (record_fd, sdk_fd, *namespace_fds)
    protocol.require(
        len(namespace_fds) == 5
        and len(set(fds)) == 7
        and min(fds) >= 3
        and all(not os.get_inheritable(fd) for fd in fds)
        and owner._ID.fullmatch(expected_sha256)
    )
    info = os.fstat(record_fd)
    seals = (
        fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE
    )
    protocol.require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == 0
        and 0 < info.st_size <= 4096
        and fcntl.fcntl(record_fd, fcntl.F_GET_SEALS) == seals
    )
    raw = os.pread(record_fd, info.st_size, 0)
    protocol.require(sha256(raw).hexdigest() == expected_sha256)
    record = workspace_podman._json(raw)
    protocol.require(
        type(record) is dict
        and record.keys()
        == {
            "format",
            "boot",
            "source",
            "runner",
            "namespaces",
            "link",
            "sha256",
            "sdk_policy_sha256",
        }
        and record["format"] == "studio-conversion-deployment-v1"
        and record["boot"] == boot.hex()
        and record["source"] == source_commit
        and record["runner"] == runner_commit
    )
    measurements = Measurements(**record["sha256"])
    protocol.require(measurements.interpreter == interpreter_sha256)
    with ExitStack() as files:
        retained = tuple(egress._retain(files, fd) for fd in namespace_fds)
        protocol.require(
            record["namespaces"]
            == [[os.fstat(fd).st_dev, os.fstat(fd).st_ino] for fd in retained]
        )
        archive = egress._retain(files, sdk_fd)
        info = os.fstat(archive)
        protocol.require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == 0
            and not info.st_mode & 0o022
            and fcntl.fcntl(archive, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
        )
        from .conversion_case_provision import _digest, sdk_policy_sha256

        protocol.require(
            record["sdk_policy_sha256"] == sdk_policy_sha256()
            and _digest(archive, 256 * 1024**2, deadline_ns / protocol.SECOND)
            == measurements.warm_sdk
            and protocol.file_stamp(os.fstat(archive)) == protocol.file_stamp(info)
        )
        topology = link.Topology(boot, *retained, **record["link"])
        topology.identities()
        for path, digest in (
            (link._IP, measurements.ip),
            (registry._NFT, measurements.nft),
            (passive._system_catatonit(), measurements.catatonit),
            *egress._DEBIAN_PROGRAMS,
        ):
            link._pin_executable(files, path, digest, deadline_ns)
        protocol.Wire.remaining(deadline_ns)
        yield _ApprovedDeployment(topology, measurements, archive, deadline_ns)


def _complete(approver, result, deadline_ns, *, retire_scope, reviewed_guest):
    # Zero also attests final deny and retirement of the separate pasta leaf.
    guest.reap(approver, deadline_ns)
    retire_scope()
    protocol.Wire.remaining(deadline_ns)
    protocol.require(reviewed_guest(deadline_ns=deadline_ns) is True)
    protocol.Wire.remaining(deadline_ns)
    return CompletedApproval(result, deadline_ns)


def _pin(files, path, identity, *, directory=False, system=False):
    return workspace_podman._pin(
        files,
        str(path),
        identity.uid,
        owner=0 if system else identity.uid,
        directory=directory,
    )


def _read(pin, maximum):
    pin.recheck()
    raw = workspace_podman._read_pin(pin, maximum + 1)
    protocol.require(0 < len(raw) <= maximum)
    pin.recheck()
    return raw


class Store:
    """Independent observer; always execute the signed engine as the case user."""

    def __init__(self, files, batch, identity, podman, python_sha, *, check_guest):
        self.files, self.root, self.identity = (
            files,
            batch / donor._STORE_NAME,
            identity,
        )
        self.podman, self.python_sha, self.check_guest = podman, python_sha, check_guest
        self.runtime_root = batch / "a"
        self.boot = str(UUID(bytes=identity.boot)).encode("ascii") + b"\n"
        self.pins = tuple(
            _pin(files, path, identity, directory=True)
            for path in (self.root, *(self.root / name for name in donor._STORE_DIRS))
        )
        protocol.require(
            len({pin.stamp[:2] for pin in self.pins}) == len(self.pins)
            and all(
                pin.stamp[0] == self.pins[0].stamp[0]
                and pin.stamp[2] == self.pins[0].stamp[2]
                and not pin.stamp[-1] & 0o7077
                for pin in self.pins
            )
            and sha256(
                b"studio-conversion-store-v2\0"
                + self.boot
                + json.dumps(
                    [(pin.path, pin.stamp[:3]) for pin in self.pins],
                    separators=(",", ":"),
                ).encode("ascii")
            ).hexdigest()
            == identity.store
        )
        roots = (donor._GRAPHROOT, donor._RUNROOT, donor._VOLUMES)
        paths = {pin.path: pin for pin in self.pins}
        self.roots = tuple(
            (path, *paths[str(path)].stamp[:2])
            for path in (self.root / p for p in roots)
        )
        self.alive = self.selectors = self.marker = self.lock = None
        self.prefix = (
            f"/proc/self/fd/{podman.fd}",
            "--remote=false",
            *(
                name + str(row[0])
                for name, row in zip(
                    ("--root=", "--runroot=", "--volumepath="), self.roots, strict=True
                )
            ),
        )
        self.env = {
            "PATH": "/usr/bin:/bin",
            "LC_ALL": "C.UTF-8",
            **{
                key: str(self.runtime_root / leaf)
                for key, leaf in (
                    ("HOME", "host"),
                    ("XDG_RUNTIME_DIR", "r"),
                    ("XDG_CONFIG_HOME", "config"),
                    ("XDG_DATA_HOME", "data"),
                    ("TMPDIR", "tmp"),
                )
            },
        }
        protocol.require(not os.path.lexists(self.root / donor._ENGINE_TMP / "alive"))
        protocol.require(not os.path.lexists(self.runtime_root))
        donor._require_empty_store(self.root, identity.uid)

    def _pin_case(self, path):
        pin = _pin(self.files, path, self.identity)
        protocol.require(
            pin.stamp[0] == self.pins[0].stamp[0]
            and pin.stamp[2] == self.pins[0].stamp[2]
        )
        return pin

    def _init_readback(self):
        self.alive = self._pin_case(self.root / donor._ENGINE_TMP / "alive")
        config = self.runtime_root / "config/containers"
        self.selectors = tuple(
            self._pin_case(config / leaf)
            for leaf in ("storage.conf", "containers.conf")
        )
        expected = donor._store_settings(self.root)
        protocol.require(tuple(_read(pin, 4096) for pin in self.selectors) == expected)
        self.env.update(
            zip(
                ("CONTAINERS_STORAGE_CONF", "CONTAINERS_CONF"),
                (pin.path for pin in self.selectors),
                strict=True,
            )
        )

    def current(self, *, deadline_ns):
        protocol.Wire.remaining(deadline_ns)
        protocol.require(self.check_guest() is True)
        protocol.require(
            egress._executable_stamp(os.fstat(self.podman.fd)) == self.podman.stamp
        )
        for pin in self.pins:
            pin.recheck()
        if self.alive is None:
            self._init_readback()
        protocol.require(_read(self.alive, 64) == self.boot)
        for pin in self.selectors:
            pin.recheck()
        return True

    def storage(self):
        pin = self.selectors[0]
        pin.recheck()
        return pin.path, protocol.file_stamp(os.fstat(pin.fd))

    def _command(self, argv, deadline_ns, *, exits=(0,)):
        self.current(deadline_ns=deadline_ns)
        status, raw = guest.command_status(
            (*self.prefix, *argv),
            deadline_ns=min(deadline_ns, monotonic_ns() + 8 * protocol.SECOND),
            limit=1024**2,
            pass_fds=(self.podman.fd,),
            env=self.env,
            credentials={
                "user": self.identity.uid,
                "group": self.identity.gid,
                "extra_groups": (),
            },
            exits=exits,
        )
        self.current(deadline_ns=deadline_ns)
        return status, raw

    def inspect(self, kind, subject, *, deadline_ns):
        allowed_image = (
            kind == "image" and subject in native_preflight.STAGE_IMAGES.values()
        )
        protocol.require(
            allowed_image or kind == "container" and owner._ID.fullmatch(subject)
        )
        raw = self._command((kind, "inspect", "--", subject), deadline_ns)[1]
        rows = workspace_podman._json(raw)
        protocol.require(
            type(rows) is list and len(rows) == 1 and type(rows[0]) is dict
        )
        if allowed_image:
            return {**rows[0], "PythonSHA256": self.python_sha}
        protocol.require(rows[0]["Id"] == subject)
        return rows[0]

    def exists(self, subject, *, deadline_ns):
        protocol.require(
            owner._ID.fullmatch(subject)
            or re.fullmatch(
                r"oc-box-native-preflight-[a-f0-9]{32}-(?:probe|stage)", subject
            )
        )
        status, raw = self._command(
            ("container", "exists", "--", subject), deadline_ns, exits=(0, 1)
        )
        protocol.require(not raw)
        return status

    def container(self, subject, *, deadline_ns):
        if self.exists(subject, deadline_ns=deadline_ns) == 1:
            return None
        return self.inspect("container", subject, deadline_ns=deadline_ns)

    def registration(self):
        project = self.runtime_root / "project"
        if self.marker is None:
            self.marker = self._pin_case(project / box.MARKER)
        raw = _read(self.marker, 33)
        protocol.require(re.fullmatch(rb"[a-f0-9]{32}\n", raw))
        workspace = self.runtime_root / "registry/workspaces" / raw[:-1].decode("ascii")
        with ExitStack() as files:
            pin = _pin(files, workspace / "workspace.json", self.identity)
            data = workspace_podman._json(_read(pin, 128 * 1024))
        protocol.require(
            data["id"] == workspace.name
            and data["project"] == str(project)
            and data["container"] == "oc-box-" + workspace.name
            and data["home_volume"] == "oc-box-home-" + workspace.name
        )
        return workspace, data

    def review(self, task, *, deadline_ns):
        task._live()
        workspace, data = self.registration()
        if self.lock is None:
            self.lock = self._pin_case(workspace / "lock")
        raw = self._command(
            ("container", "inspect", "--", data["container"]), deadline_ns
        )[1]
        (row,) = workspace_podman._json(raw)
        protocol.require(donor._stock_network(row))
        task._live()
        return owner.StoppedLegacy.bind(box, data, row, uid=self.identity.uid)

    def released(self, proof, *, deadline_ns):
        self.lock.recheck()
        with open(f"/proc/self/fd/{self.lock.fd}", "rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            _, data = self.registration()
            row = self.inspect("container", proof.replacement, deadline_ns=deadline_ns)
            protocol.require(
                migration.replacement_matches(data, row)
                and migration._stopped(row, ("stopped", "exited"))
                and witness._generation(row["State"]["StartedAt"])
                >= witness._generation(proof.stopped)
                and self.exists(proof.original, deadline_ns=deadline_ns) == 1
                and migration.RETIRE not in data
            )
            self.lock.recheck()
        return True


def _before_start(args, store, target, helper_path):
    if args[:1] == (b"start",):
        protocol.require(
            len(args) == 2 and owner._ID.fullmatch(args[1].decode("ascii"))
        )
        return True
    if args[:1] in ((b"commit",), (b"create",), (b"rename",)):
        _, data = store.registration()
        record = migration.Conversion._validated_record(data[migration.FIELD])
        protocol.require(
            record["source"] == target.original_id
            and record["base"] == target.image
            and record["mode"] == "snapshot"
            and record["target"] == migration._GRACEFUL
        )
        token = record["token"]
        stem = "oc-box-entrypoint-" + token
        if args[:1] == (b"commit",):
            expected = (
                "commit",
                "--quiet",
                "--pause=false",
                "--include-volumes=false",
                "--change",
                f"LABEL {migration._LABEL}={token}",
                target.original_id,
                "localhost/" + stem,
            )
        elif args[:1] == (b"create",):
            create = box.container_create_args(
                {**data, "container": stem + "-new", "image": record["image"]},
                target.project,
                conversion=token,
            )
            index = create.index("--init") + 1
            expected = (*create[:index], "--init-path", helper_path, *create[index:])
        else:
            expected = ("rename", target.original_id, stem + "-old")
        protocol.require(args == tuple(map(os.fsencode, expected)))
        return False
    return _read_command(args)


def _read_command(args):
    protocol.require(
        args[:1] in ((b"info",), (b"ps",), (b"inspect",))
        or args[:2]
        in (
            (b"container", b"inspect"),
            (b"container", b"exists"),
            (b"volume", b"inspect"),
            (b"image", b"exists"),
            (b"image", b"inspect"),
        )
    )
    return False


def _lifecycle(files, control, task, target, *, store, helper, deadline_ns):
    path, catatonit, digest = helper
    init = witness.PassiveInit(files, catatonit, digest)
    prefix = supervisor._engine_prefix(task, store.podman.fd, store.roots)
    bound = []

    def classify(args):
        if not bound:
            return _before_start(args, store, target, path)
        lifecycle = bound[0]
        return args == lifecycle._commands[lifecycle._index] or _read_command(args)

    events = files.enter_context(
        trace.arm(
            task,
            control,
            deadline_ns,
            prefix=prefix,
            podman_stamp=store.podman.stamp,
            classify=classify,
        )
    )

    def bind(*, deadline_ns):
        held = events.hold(deadline_ns=deadline_ns)
        _, data = store.registration()
        record = migration.Conversion._validated_record(data[migration.FIELD])
        token, original, replacement = (
            record["token"],
            record["source"],
            record["candidate"],
        )
        protocol.require(
            original == target.original_id
            and record["base"] == target.image
            and record["mode"] == "snapshot"
            and record["target"] == migration._GRACEFUL
            and owner._ID.fullmatch(replacement)
        )
        candidate = store.inspect("container", replacement, deadline_ns=deadline_ns)
        protocol.require(
            candidate["Name"] == "oc-box-entrypoint-" + token + "-new"
            and owner._image(candidate["Image"]) == record["image"]
            and candidate["Config"]["Labels"][migration._LABEL] == token
        )
        observed = witness.Lifecycle(
            target=target,
            source=original,
            candidate=replacement,
            parked="oc-box-entrypoint-" + token + "-old",
            inspect=store.container,
            prefix=prefix,
            init=init,
            deadline_ns=deadline_ns,
            events=events,
            verify_exec=events.verify_exec,
            owner=task,
        )
        protocol.require(events.verify_exec(held))
        bound.append(observed)
        return observed

    return witness.PendingLifecycle(task, target, bind)


def run(
    *,
    batch,
    identity,
    approved,
    reviewed_guest,
    plan,
    dispatch,
    deadline_ns,
):
    """Place a single private approval supervisor and wait for its real exit.

    ``reviewed_guest`` rechecks the pinned carrier's clean source, actual boot,
    block store and installed launcher. ``dispatch(spawn, cutoff)`` runs the
    approval turn in the original root process with the narrower deadline.
    Its spawn uses only the checked ordered plan. The ordered exchange
    continues to own each authoritative wait.
    """
    registry._require_guest_root()
    protocol.require(type(deadline_ns) is int and type(approved) is _ApprovedDeployment)
    topology, measurements = approved.topology, approved.measurements
    protocol.require(deadline_ns == approved.deadline_ns)
    protocol.require(
        type(identity) is supervisor.CaseIdentity
        and identity.uid > 0
        and identity.gid > 0
        and type(topology) is link.Topology
        and topology.boot == identity.boot
        and type(measurements) is Measurements
        and type(plan) is carrier.OrderedPlan
        and measurements.warm_sdk == identity.warm_sdk
        and egress._network(Path("/proc/thread-self/ns/net"))
        == egress._net_identity(topology.initial_net)
    )
    protocol.Wire.remaining(deadline_ns)
    protocol.require(reviewed_guest(deadline_ns=deadline_ns) is True)
    protocol.Wire.remaining(deadline_ns)
    plan = plan.bind(batch, identity, deadline_ns=deadline_ns)
    protocol.require(plan.common[7] == measurements.interpreter)
    topology.identities()
    with ExitStack() as files:
        launcher = batch / "installation/bin/oc-box"
        pinned_launcher = _pin(files, launcher, identity)
        protocol.require(
            sha256(_read(pinned_launcher, 8192)).hexdigest() == identity.launcher
        )
        python = Path("/proc/self/exe").resolve(strict=True)
        interpreter = link._pin_executable(
            files, python, measurements.interpreter, deadline_ns
        )
        protocol.require(
            os.path.samestat(plan.interpreter.stat(), os.fstat(interpreter.fd))
        )
        podman, pasta = (
            link._pin_executable(files, path, digest, deadline_ns)
            for path, digest in egress._DEBIAN_PROGRAMS
        )
        helper = passive._system_catatonit()
        catatonit = link._pin_executable(
            files, helper, measurements.catatonit, deadline_ns
        )
        sdk = files.enter_context(os.fdopen(os.dup(approved.sdk_fd), "rb"))
        from .conversion_case_provision import _digest

        before = os.fstat(sdk.fileno())
        protocol.require(
            stat.S_ISREG(before.st_mode)
            and before.st_uid == 0
            and not before.st_mode & 0o022
            and fcntl.fcntl(sdk.fileno(), fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
            and _digest(sdk.fileno(), 256 * 1024**2, deadline_ns / protocol.SECOND)
            == identity.warm_sdk
            and protocol.file_stamp(os.fstat(sdk.fileno()))
            == protocol.file_stamp(before)
        )
        scope, cgroup, retire_scope = files.enter_context(
            link._leaf(deadline_ns, approval=True)
        )
        bridge = carrier.Bridge(
            files,
            plan,
            identity,
            topology,
            registry._CGROUP_ROOT / scope,
            cgroup,
            deadline_ns,
        )
        resources = (
            0,
            1,
            2,
            cgroup,
            sdk.fileno(),
            pinned_launcher.fd,
            podman.fd,
            pasta.fd,
            catatonit.fd,
            topology.initial_net,
            topology.userns,
            topology.approval,
            topology.guardian,
            topology.browser,
        )

        def deploy():
            # guest.child closed the carrier-only FDs. Disarm their Python
            # wrappers before opening other child resources with reused slots.
            for endpoint in bridge.parent:
                endpoint.detach()
            approver = os.getpid()

            def current():
                registry._require_guest_root()
                topology.identities()
                here = egress._network(Path("/proc/thread-self/ns/net"))
                if os.getpid() == approver:
                    expected = (topology.initial_net, topology.approval)
                elif os.getppid() == approver:
                    expected = (topology.guardian,)
                else:
                    return False
                return here in tuple(egress._net_identity(fd) for fd in expected)

            def check_store():
                pinned_launcher.recheck()
                topology.namespaces()
                protocol.require(
                    os.path.samestat(
                        (registry._CGROUP_ROOT / scope).lstat(), os.fstat(cgroup)
                    )
                    and egress._read(Path("/proc/self/cgroup"), 4096)
                    == b"0::/" + scope.encode("ascii") + b"\n"
                )
                return current()

            with ExitStack() as custody:
                store = Store(
                    custody,
                    batch,
                    identity,
                    podman,
                    measurements.preflight_python,
                    check_guest=check_store,
                )
                isolated = link.IsolatedLink(
                    topology, ip_sha256=measurements.ip, nft_sha256=measurements.nft
                )
                instance = supervisor.Supervisor(
                    topology=topology,
                    link=isolated,
                    podman_elf=podman.fd,
                    pasta_elf=pasta.fd,
                    box=box,
                    launcher=launcher,
                    interpreter=interpreter.stamp,
                    runtime=batch / "a/r",
                    store=store.roots,
                    storage=store.storage,
                    recheck=store.current,
                    inspect=store.inspect,
                    exists=store.exists,
                    review=store.review,
                    lifecycle=lambda *args, **kwargs: _lifecycle(
                        *args,
                        store=store,
                        helper=(helper, catatonit.fd, measurements.catatonit),
                        **kwargs,
                    ),
                    released=store.released,
                )
                admission = registry._DEPLOYMENT.set(current)
                try:
                    supervisor.owned_worker(
                        instance,
                        bridge,
                        identity=identity,
                        cgroup_fd=cgroup,
                        deadline_ns=deadline_ns,
                        sdk_fd=sdk.fileno(),
                    )
                finally:
                    registry._DEPLOYMENT.reset(admission)

        with guest.child(deploy, keep=(*resources, *bridge.child_fds())) as task:
            result = bridge.dispatch(task, dispatch)
            return _complete(
                task,
                result,
                deadline_ns,
                retire_scope=retire_scope,
                reviewed_guest=reviewed_guest,
            )

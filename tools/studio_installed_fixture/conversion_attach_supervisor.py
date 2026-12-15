"""The closed Studio approval adapter for one signed Debian attach.

The deployment supplies the original owner and installed package pins, the
reviewed store's bounded local engine reader, and separate packet witnesses.
The reader runs in the approved rootless engine context (not the privileged
tracer's credentials), honors the cutoff, and never spawns under the traced
owner. It accepts only the read-only operations used here.

The deployment starts the existing guardian as a direct child of this tracer
on the pinned private link and prepares a fresh, root-owned cgroup leaf. It
supplies those through RegistryLink. There is no topology provisioning and
no public network path from this adapter. It must ultimately be run as a
dedicated single-threaded root process in the approval namespace, after
positive disposable-guest verification. The live entry remains closed.
"""

from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass, replace
from hashlib import sha256
import os
from pathlib import Path
import re
import select
import socket
import stat
from threading import active_count, get_native_id

from oc_box import native_preflight as preflight, studio_approval as protocol

from . import conversion_attach_trace as trace
from . import conversion_registry_fence as registry
from . import conversion_stage_egress as egress
from .conversion_approval import ArmedStage
from .conversion_registry_link import IsolatedLink, RegistryLink


_VERSION = "2.4.1"
_RELEASE = "conversion-stock-attach-unverified"
_FD_NAME = re.compile(r"[3-9]|[1-9][0-9]{1,8}")


@dataclass(frozen=True, slots=True, repr=False)
class _Plan:
    reference: str
    image: str
    create: tuple[str, ...]
    attach: tuple[str, ...]
    scratch: Path
    runtime: Path
    prefix: tuple[str, ...]
    script_digest: str
    python_digest: str
    name: str
    container: str
    token: str


def _image_id(value):
    ident = value.removeprefix("sha256:")
    protocol.require(preflight.SHA256.fullmatch(ident))
    return ident


def _stage_mount(row):
    mounts = row["Mounts"]
    protocol.require(type(mounts) is list and len(mounts) == 1)
    mount = mounts[0]
    source = mount["Source"]
    path = Path(source)
    protocol.require(
        mount["Type"] == "bind"
        and mount["Destination"] == "/scratch"
        and mount["RW"] is True
        and path.parent.parent == Path("/tmp")
        and egress._SCRATCH.fullmatch(path.parent.name)
        and path.name == "artifacts"
        and str(path) == source
    )
    return path


def _stage_shape(row, *, ident, name, image, token):
    labels = row["Config"]["Labels"]
    host = row["HostConfig"]
    protocol.require(
        row["Id"] == ident
        and row["Name"] == name
        and _image_id(row["Image"]) == image
        and labels.get(preflight._LABEL) == token
        and labels.get(preflight._PHASE) == "stage"
        and host["NetworkMode"] in ("pasta", "pasta:--no-map-gw")
        and host["PortBindings"] in (None, {})
        and host["ReadonlyRootfs"] is True
        and host["Privileged"] is False
        and not host.get("Devices")
        and not host.get("DeviceRequests")
        and not host.get("PublishAllPorts")
    )
    return _stage_mount(row)


def _directories(files, scratch, uid):
    """Retain the exact original scratch and its mount/config directories."""
    directories = []
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    for path in (scratch, scratch / "artifacts", scratch / "home/.config/containers"):
        protocol.require(path.resolve(strict=True) == path)
        fd = os.open(path, flags)
        files.callback(os.close, fd)
        row = os.fstat(fd)
        protocol.require(row.st_uid == uid and not row.st_mode & 0o022)
        directories.append((path, fd))
    return tuple(directories)


def _readback_directories(directories):
    for path, fd in directories:
        protocol.require(
            path.resolve(strict=True) == path
            and os.path.samestat(os.fstat(fd), path.lstat())
        )


def _plan(
    box, owner, uid, reviewed_prefix, runtime, request, image, python_digest, row
):
    reference = preflight.STAGE_IMAGES.get(os.uname().machine)
    protocol.require(reference is not None)
    image_id = _image_id(image)
    protocol.require(
        type(python_digest) is str and preflight.SHA256.fullmatch(python_digest)
    )
    name = f"oc-box-native-preflight-{request.token}-stage"
    artifacts = _stage_shape(
        row, ident=request.container, name=name, image=image_id, token=request.token
    )
    state = row["State"]
    protocol.require(
        state["Status"] in ("configured", "created")
        and state["Running"] is False
        and type(state["Pid"]) is int
        and state["Pid"] == 0
        and row["NetworkSettings"].get("SandboxKey") in (None, "")
    )
    actual = row["Config"]["CreateCommand"]
    proc = owner._live()
    prefix = tuple(reviewed_prefix)
    protocol.require(
        len(prefix) == 5
        and prefix[1] == "--remote=false"
        and prefix[0].startswith(f"/proc/{owner.pid}/fd/")
        and _FD_NAME.fullmatch(Path(prefix[0]).name)
        and os.stat(proc).st_uid == uid
    )
    env = {"XDG_CONFIG_HOME": str(artifacts.parent / "home/.config")}
    stage, _, _ = preflight._scripts(box, _VERSION, preflight._STUDIO_STAGE)
    # Preparation diagnostics only prepend the shipped closed exit alphabet.
    detailed = {value: key for key, value in preflight._STAGE_DETAIL_EXITS.items()}
    matching = []
    for script in (stage, f"_STAGE_DETAIL_EXITS = {detailed!r}\n" + stage):
        args = preflight._Scratch._create_args(
            name,
            "stage",
            script,
            (_VERSION,),
            preflight._STAGE_SECONDS,
            token=request.token,
            artifacts=artifacts,
            image=image_id,
        )
        create = preflight._engine_command(prefix, env, args)
        attach = preflight._engine_command(
            prefix, env, ("start", "--attach", request.container)
        )
        if (
            actual == list(create)
            and protocol.stage_digest(reference, image_id, create, attach)
            == request.digest
        ):
            matching.append(
                _Plan(
                    reference,
                    image_id,
                    create,
                    attach,
                    artifacts.parent,
                    runtime,
                    prefix,
                    sha256(os.fsencode(script)).hexdigest(),
                    python_digest,
                    name,
                    request.container,
                    request.token,
                )
            )
    protocol.require(len(matching) == 1)
    return matching[0]


def _net_fd(files, proc, path):
    fd = os.open(
        proc / "root" / path.relative_to("/"),
        os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
    )
    files.callback(os.close, fd)
    egress._net_identity(fd)
    return fd


def _check_before_release(approval, fence, deadline):
    protocol.Wire.remaining(deadline)
    approval.idle()
    protocol.require(not fence._guardian._exited())


def _ready_barrier(binding, contents, uid, wire, fence, deadline):
    while True:
        _check_before_release(wire, fence, deadline)
        binding.recheck()
        try:
            fd = os.open(
                ".studio-stage-ready",
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                dir_fd=contents,
            )
        except FileNotFoundError:
            pass
        else:
            with os.fdopen(fd, "rb") as marker:
                info = os.fstat(fd)
                protocol.require(
                    stat.S_ISREG(info.st_mode)
                    and info.st_uid == uid
                    and info.st_nlink == 1
                    and not info.st_mode & 0o077
                )
                raw = marker.read(7)
                if raw == b"ready\n":
                    return
                protocol.require(not raw)
        select.select([], [], [], min(0.025, protocol.Wire.remaining(deadline)))


def _release_barrier(contents):
    temporary = ".studio-stage-release-tmp"
    flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_CREAT | os.O_EXCL
    fd = os.open(temporary, flags, 0o644, dir_fd=contents)
    try:
        os.fchmod(fd, 0o644)
        protocol.require(os.write(fd, b"withdrawn\n") == 10)
        os.link(
            temporary,
            ".studio-stage-release",
            src_dir_fd=contents,
            dst_dir_fd=contents,
            follow_symlinks=False,
        )
    finally:
        os.close(fd)
        os.unlink(temporary, dir_fd=contents)


class StockAttach:
    """One-use `arm_stage` supplied to conversion_approval.serve by deployment.

    ``check_store`` verifies the boot-bound original engine, roots and
    continued isolated topology. ``inspect`` reads the exact reviewed store.
    Its ``image`` results contain native inspect IDs, manifest digests,
    platform and the independently reviewed offline ``PythonSHA256``;
    its ``container`` results are native inspect rows. ``exists``
    returns the exact engine exit 0 (present) or 1 (absent). All take
    ``deadline_ns=`` and must avoid competing Podman commands during the first
    exec stop. ``link`` is the fixed IsolatedLink, with the directly forked
    guardian and the same cgroup, socket and packet evidence until cleanup.
    """

    def __init__(
        self,
        *,
        box,
        owner,
        uid,
        boot,
        prefix,
        runtime,
        podman_elf,
        pasta_elf,
        check_store,
        inspect,
        exists,
        link,
    ):
        self.box, self.owner, self.uid, self.boot = box, owner, uid, boot
        self.prefix, self.runtime = prefix, runtime
        self.podman_elf, self.pasta_elf = podman_elf, pasta_elf
        self.check_store, self.inspect, self.exists = check_store, inspect, exists
        self.link = link
        self._used = False

    def _current(self, wire, deadline):
        protocol.Wire.remaining(deadline)
        wire.idle()
        self.owner._live()
        protocol.require(
            protocol.boot_identity() == self.boot
            and self.check_store(deadline_ns=deadline) is True
        )
        protocol.Wire.remaining(deadline)

    @contextmanager
    def __call__(self, request, debian, *, wire, deadline_ns):
        registry._require_verified_supervisor(registry.FenceUnverified)
        try:
            with self._arm(
                request, debian, wire=wire, deadline_ns=deadline_ns
            ) as stage:
                yield stage
        except (OSError, ValueError, TypeError, LookupError, AttributeError):
            raise registry.FenceUnverified(_RELEASE) from None

    @contextmanager
    def _arm(self, request, debian, *, wire, deadline_ns):
        protocol.require(
            not self._used
            and get_native_id() == os.getpid()
            and active_count() == 1
            and type(request) is protocol.StageRequest
            and deadline_ns == request.cutoff
            and type(debian) is egress._DebianPastaProfile
            and type(wire) is protocol.Wire
            and wire.peer[0] == self.owner.pid
            and wire.peer[1] == self.uid > 0
            and os.path.samestat(os.fstat(wire.pidfd), os.fstat(self.owner.pidfd))
            and isinstance(self.runtime, Path)
            and self.runtime.is_absolute()
            and protocol.Wire.remaining(deadline_ns) <= preflight._STAGE_SECONDS
            and type(self.link) is IsolatedLink
        )
        self._used = True
        self._current(wire, deadline_ns)
        debian.check(self.podman_elf, self.pasta_elf)
        reference = preflight.STAGE_IMAGES[os.uname().machine]
        image = self.inspect("image", reference, deadline_ns=deadline_ns)
        protocol.require(
            image["Digest"] == reference.split("@", 1)[1]
            and image["Os"] == "linux"
            and image["Architecture"]
            == {"x86_64": "amd64", "aarch64": "arm64"}[os.uname().machine]
        )
        row = self.inspect("container", request.container, deadline_ns=deadline_ns)
        plan = _plan(
            self.box,
            self.owner,
            self.uid,
            self.prefix,
            self.runtime,
            request,
            image["Id"],
            image["PythonSHA256"],
            row,
        )
        protocol.require(
            egress._executable_stamp(os.stat(plan.prefix[0]))
            == egress._executable_stamp(os.fstat(self.podman_elf))
        )
        with ExitStack() as files:
            directories = _directories(files, plan.scratch, self.uid)
            for marker in (
                ".studio-stage-ready",
                ".studio-stage-release",
                ".studio-stage-release-tmp",
            ):
                try:
                    os.stat(marker, dir_fd=directories[1][1], follow_symlinks=False)
                except FileNotFoundError:
                    continue
                raise protocol.Unverified()
            link = files.enter_context(
                self.link(deadline_ns=deadline_ns, approval=wire)
            )
            protocol.require(type(link) is RegistryLink)
            fence = files.enter_context(
                registry.kernel_fence(
                    leaf=link.leaf,
                    upstream=link.approval_ns,
                    browser=link.browser_ns,
                    interface=link.interface,
                    deadline_ns=deadline_ns,
                    control=link.control,
                    guardian=link.guardian,
                    approval=wire,
                    topology=link.topology,
                    executable=link.nft,
                    early=link.early,
                )
            )
            self._current(wire, deadline_ns)
            link.witness.before(fence)
            _readback_directories(directories)

            def cancel():
                with suppress(OSError):
                    wire.endpoint.shutdown(socket.SHUT_RDWR)
                fence.close_and_reap()

            # Cancel the wire before resuming even a partially seized owner.
            traced = files.enter_context(
                trace.seize_owner(self.owner, wire, deadline_ns, abort=cancel)
            )
            files.callback(cancel)
            ready_binding = []
            observations = []
            artifacts = directories[1][1]

            @contextmanager
            def activate(*, deadline_ns):
                protocol.require(deadline_ns == request.cutoff and not ready_binding)
                _readback_directories(directories)
                traced.release_owner()
                with self._activate(
                    files, traced, plan, debian, wire, fence, link, deadline_ns
                ) as binding:
                    link.witness.observe(binding)
                    _ready_barrier(
                        binding, artifacts, self.uid, wire, fence, deadline_ns
                    )
                    link.witness.prove_live()
                    ready_binding.append(binding)
                    yield binding

            def removed(*, deadline_ns):
                protocol.require(deadline_ns == request.cutoff)
                self._current(wire, deadline_ns)
                return all(
                    self._absent(target, deadline_ns)
                    for target in (plan.container, plan.name)
                )

            def check_cutoff(deadline):
                protocol.require(deadline == request.cutoff and len(ready_binding) == 1)
                protocol.Wire.remaining(deadline)
                wire.idle()
                ready_binding[0].recheck()

            def established(*, deadline_ns):
                check_cutoff(deadline_ns)
                protocol.require(not observations)
                observations.extend(link.witness.deny(ready_binding[0]))
                return observations[0]

            def new(*, deadline_ns):
                check_cutoff(deadline_ns)
                protocol.require(len(observations) == 2)
                return observations[1]

            def release(*, deadline_ns):
                check_cutoff(deadline_ns)
                _readback_directories(directories)
                _release_barrier(artifacts)

            def probe_removed(probe, *, deadline_ns):
                protocol.require(
                    probe != plan.container and preflight.SHA256.fullmatch(probe)
                )
                self._current(wire, deadline_ns)
                fence.verify_empty_leaf()
                return (
                    self._absent(probe, deadline_ns)
                    and self._absent(
                        f"oc-box-native-preflight-{plan.token}-probe", deadline_ns
                    )
                    and not os.path.lexists(plan.scratch)
                )

            def finish(*, deadline_ns):
                protocol.Wire.remaining(deadline_ns)
                link.retire_leaf()
                protocol.Wire.remaining(deadline_ns)

            yield ArmedStage(
                plan.reference,
                plan.image,
                plan.create,
                plan.attach,
                fence,
                activate,
                removed,
                established,
                new,
                release,
                probe_removed,
                finish,
            )

    def _absent(self, target, deadline):
        status = self.exists(target, deadline_ns=deadline)
        return type(status) is int and status == 1

    @contextmanager
    def _activate(self, files, traced, plan, debian, wire, fence, link, deadline):
        podman_stamp, pasta_stamp = debian.stamps
        launcher, attach, pasta, status = traced.first_pasta(
            attach_argv=tuple(map(os.fsencode, plan.attach)),
            podman_stamp=podman_stamp,
            pasta_stamp=pasta_stamp,
        )
        direct = None if trace._same_task(launcher, attach) else launcher
        raw = egress._argv(pasta._live())
        protocol.require(len(raw) >= 4 and raw[-4] == b"--netns")
        key = egress._sandbox_path(plan.runtime, raw[-3])
        expected = egress.Stage(
            plan.container,
            0,
            plan.scratch,
            plan.runtime,
            key,
            plan.script_digest,
            *tuple(path for path, _ in egress._DEBIAN_PROGRAMS),
            debian,
            plan.prefix,
        )
        # The new namespace is not in Podman's saved state until pasta succeeds.
        # Retain the actual nsfs object while pasta is stopped, then require
        # the independently inspected original container to own it.
        sandbox = _net_fd(files, attach._live(), key)
        _check_before_release(wire, fence, deadline)
        fence.capture(
            expected,
            attach,
            pasta,
            self.podman_elf,
            self.pasta_elf,
            wait_status=status,
            launcher_attach=direct,
        )
        traced.detach_others(pasta)
        _check_before_release(wire, fence, deadline)
        daemon = traced.daemon(fence, pasta)
        _check_before_release(wire, fence, deadline)
        # Do not inspect while the stock engine holds the container lock in
        # pasta setup. H means the workload has begun.
        ready = select.select(
            [fence._wire, fence._guardian.pidfd, wire.endpoint, wire.pidfd],
            [],
            [],
            protocol.Wire.remaining(deadline),
        )[0]
        protocol.require(ready == [fence._wire])
        until = fence.hold_deadline()
        row = self.inspect("container", plan.container, deadline_ns=until)
        protocol.require(
            _stage_shape(
                row,
                ident=plan.container,
                name=plan.name,
                image=plan.image,
                token=plan.token,
            )
            == plan.scratch / "artifacts"
            and row["Config"]["CreateCommand"] == list(plan.create)
            and row["NetworkSettings"]["SandboxKey"] == str(key)
        )
        state = row["State"]
        pid = state["Pid"]
        protocol.require(
            state["Running"] is True
            and state["Status"] == "running"
            and type(pid) is int
            and pid > 1
        )
        stage = traced.pin(pid)
        proc = stage._live()
        protocol.require(
            egress._network(proc / "ns/net") == egress._net_identity(sandbox)
        )
        python = self._pin_python(files, proc, plan, until)
        with egress.bind_stage(
            replace(expected, init_pid=pid),
            owner=self.owner,
            attach=attach,
            stage=stage,
            pasta=daemon,
            podman_elf=self.podman_elf,
            python_elf=python,
            pasta_elf=self.pasta_elf,
            upstream=link.approval_ns,
            browser=link.browser_ns,
            launcher_attach=direct,
        ) as binding:
            fence.activate(binding, daemon, approval=wire, witness=link.witness.token)
            yield binding

    def _pin_python(self, files, proc, plan, deadline):
        # Use the offline image measurement retained before attach. Do not
        # run another engine client within the guardian's short DNS hold.
        path = proc / "root/usr/bin/python3"
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
        files.callback(os.close, fd)
        info = os.fstat(fd)
        stamp = egress._executable_stamp(info)
        protocol.require(
            stat.S_ISREG(info.st_mode)
            and not info.st_mode & 0o6022
            and 4 <= info.st_size <= 64 * 1024**2
            and info.st_mode & 0o111
            and stamp == egress._executable_stamp((proc / "exe").stat())
            and os.pread(fd, 4, 0) == b"\x7fELF"
        )
        digest, pos = sha256(), 0
        while pos < info.st_size:
            protocol.Wire.remaining(deadline)
            part = os.pread(fd, min(1024**2, info.st_size - pos), pos)
            protocol.require(part)
            digest.update(part)
            pos += len(part)
        protocol.require(
            not os.pread(fd, 1, pos)
            and digest.hexdigest() == plan.python_digest
            and stamp == egress._executable_stamp(os.fstat(fd))
            and stamp == egress._executable_stamp((proc / "exe").stat())
        )
        return fd

"""Original-owner evidence for an owning 2.4.1 Studio guest."""

from copy import deepcopy
from dataclasses import dataclass
import os
import re
import secrets
import signal
import stat
import subprocess
from threading import current_thread
from time import monotonic

if __package__:
    from . import entrypoint_migration as migration
    from . import (
        opencode_v2_io,
        runtime_safeguard,
        web_named_native_profile,
        web_named_protocol,
        web_named_stop_fence as stop_fence,
        workspace_control,
        workspace_service,
    )
    from . import web_studio_guest_resident_supervisor as resident
else:
    import entrypoint_migration as migration
    import opencode_v2_io
    import runtime_safeguard
    import web_named_native_profile
    import web_named_protocol
    import web_named_stop_fence as stop_fence
    import web_studio_guest_resident_supervisor as resident
    import workspace_control
    import workspace_service


class GuestOwnerError(ValueError):
    def __init__(self):
        super().__init__("Studio guest original workspace owner could not be verified.")


class GuestRuntimeFloorError(ValueError):
    def __init__(self):
        super().__init__(
            "Studio could not verify the enrolled OpenCode 2.4.1 runtime and "
            "converted workspace. Keep the existing runtime safeguard."
        )


@dataclass(frozen=True, slots=True, repr=False)
class GuestOwnerIdentity:
    workspace_id: str
    generation: str
    container_id: str
    started_at: str
    endpoint: str
    native_pid: int
    version: str


_VERSION = opencode_v2_io.GUEST_OWNER_VERSION
_TOKEN = re.compile(r"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")


def guarded_resident_record(box, path, data):
    """Pre-start refusal only; the record itself cannot admit a spawn."""
    record = runtime_safeguard.load(box, path)
    if record is None:
        if migration.durable_registry(data):
            raise GuestRuntimeFloorError()
        return None
    workspace = data.get("id")
    receipt = data.get(migration.RECEIPT)
    if not (
        not migration.in_progress(data)
        and web_named_protocol._match(web_named_protocol._HEX32, workspace)
        and data.get("container") == "oc-box-" + workspace
        and record.volume == data.get("home_volume") == "oc-box-home-" + workspace
        and not data.get("devices")
        and not data.get("podman_args")
        and not data.get("restore_incomplete")
        and data.get("ready") is True
        and data.get("distro") != "alpine"
        and web_named_native_profile.is_studio_version(data.get("opencode_version"))
        and data.get("opencode_version") == record.version
        and record.ready is True
        and (
            data.get("opencode_version") != "2.4.1" or record.digest == resident._SHA256
        )
        and box.CONTAINER_OPENCODE == resident.NATIVE
        and migration.replacement_matches(data, {"Id": record.container})
        and receipt["bootstrap"] is False
    ):
        raise GuestRuntimeFloorError()
    return record


def _regular_host():
    return (
        os.environ.get("OC_BOX_CONTAINER") != "1"
        and os.getuid() != 0
        and os.getuid() == os.geteuid()
    )


def _ready_frame(raw, expected_version=_VERSION):
    if not raw.endswith(b"\n") or raw.count(b"\n") != 1 or len(raw) > 4096:
        raise GuestOwnerError()
    value = web_named_native_profile.named_native_json(raw)
    if (
        type(value) is not dict
        or set(value) != {"protocol", "endpoint", "native"}
        or value["protocol"] != opencode_v2_io.GUEST_OWNER_PROTOCOL
        or type(endpoint := value["endpoint"]) is not dict
        or endpoint.keys() != {"url", "password"}
        or type(endpoint["password"]) is not str
        or _TOKEN.fullmatch(endpoint["password"]) is None
    ):
        raise GuestOwnerError()
    port = web_named_native_profile.named_native_port(endpoint["url"])
    url = f"http://127.0.0.1:{port}"
    native = value["native"]
    if (
        endpoint["url"] != url
        or type(native) is not dict
        or native.keys() != {"version", "pid", "urls"}
        or native["version"] != expected_version
        or native["urls"] != [url]
        or type(pid := native["pid"]) is not int
        or not 0 < pid <= 2**31 - 1
    ):
        raise GuestOwnerError()
    return endpoint, pid


def _lock_stamp(path, stream):
    """Verify the exact held workspace flock, independently of native readiness."""
    fd = stream.fileno()
    info = path.with_name("lock").lstat()
    pinned = os.fstat(fd)
    identity = pinned.st_dev, pinned.st_ino
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_nlink != 1
        or info.st_mode & 0o022
        or (info.st_dev, info.st_ino) != identity
    ):
        raise GuestOwnerError()
    with open(f"/proc/self/fdinfo/{fd}", "rb") as status:
        raw = status.read(4097)
    device, inode = identity
    pid = str(os.getpid()).encode()
    identities = {f"{os.major(device):02x}:{os.minor(device):02x}:{inode}".encode()}
    if len(raw) > 4096:
        raise GuestOwnerError()
    btrfs_id = stop_fence._mountinfo_sdev_identity(raw, inode)
    if btrfs_id is not None:
        identities.add(btrfs_id)
    if not any(
        row[:1] == [b"lock:"]
        and row[2:6] == [b"FLOCK", b"ADVISORY", b"WRITE", pid]
        and len(row) == 9
        and row[6] in identities
        and row[7:] == [b"0", b"EOF"]
        for row in (line.split() for line in raw.splitlines())
    ):
        raise GuestOwnerError()
    return fd, identity


class GuestOwnerProof:
    """Host-held original owning scope, not a controller or attach protocol.

    Prepared before spawning the private worker and sealed once from that
    worker's private pipe. No gateway, lease grant, or shutdown authority.
    An installed prepared handoff must carry the still-held engine pin from
    passive startup and the exact inspected running ID and generation. It
    cannot be sealed or turned into the legacy worker command.
    """

    def __init__(
        self,
        owner,
        stop_token,
        *,
        engine=None,
        engine_env=None,
        running=None,
        deadline=None,
    ):
        if type(owner) is not workspace_service.Owner:
            raise GuestOwnerError()
        held = workspace_service.LIFECYCLE_LOCK.get()
        # Nested conversion evidence must not change in place with owner.data.
        data = deepcopy(owner.data) if engine is not None else dict(owner.data)
        if (
            not _regular_host()
            or owner.child is not None
            or owner.ready
            or owner.bound
            or owner.listener is not None
            or owner._named_stop_token is not None
            or type(held) is not tuple
            or len(held) != 2
            or held[0] != owner.path
            or not web_named_protocol._match(web_named_protocol._HEX32, data.get("id"))
            or not web_named_protocol._match(web_named_protocol._HEX64, stop_token)
            or not web_named_protocol._match(
                web_named_protocol._NAME, data.get("container")
            )
            or not web_named_native_profile.is_studio_version(
                data.get("opencode_version")
            )
            or data.get("ready") is not True
            or data.get("podman_args")
            or data.get("devices")
        ):
            raise GuestOwnerError()
        self.owner, self.data, self.stop_token = owner, data, stop_token
        self._version = data["opencode_version"]
        self._foreground = current_thread()
        self._lock_file = held[1]
        self._lock_fd = self._lock_file.fileno()
        info = os.fstat(self._lock_fd)
        self._lock_identity = info.st_dev, info.st_ino
        self._identity = self._child = self._connection = None
        self._retired = False
        self._gateway_claimed = False
        self._foreground_studio = None
        self._resident_claimed = False
        self._generation = secrets.token_hex(16)
        self._engine = engine
        self._floor = None
        if engine is None:
            if engine_env is not None or running is not None or deadline is not None:
                raise GuestOwnerError()
            self._engine_env = owner.box.maintenance_host_env()
        else:
            if __package__:
                from .web_studio_guest_resident_producer import _EnginePin
            else:
                from web_studio_guest_resident_producer import _EnginePin

            if (
                type(engine) is not _EnginePin
                or type(engine_env) is not dict
                or tuple(sorted(engine_env.items())) != engine.environment
                or type(running) is not tuple
                or len(running) != 2
                or not web_named_protocol._match(web_named_protocol._HEX64, running[0])
                or not web_named_protocol._match(
                    web_named_protocol._STARTED, running[1]
                )
                or type(deadline) not in (int, float)
                or not workspace_service._original_lifecycle_context()
            ):
                raise GuestOwnerError()
            self._engine_env = engine_env.copy()
            self._floor = guarded_resident_record(owner.box, owner.path, data)
            if self._floor is not None and self._floor.container != running[0]:
                raise GuestOwnerError()
        self._check_local()
        if engine is None:
            self._run = web_named_protocol._running_instance(
                owner.box, data, data["container"], env=self._engine_env
            )
        else:
            self._run = running
            self._check_run(deadline=deadline)
        self._check_local()

    def _check_local(self):
        path = self.owner.path
        if (
            self._retired
            or _lock_stamp(path, self._lock_file)
            != (self._lock_fd, self._lock_identity)
            or not workspace_control.unchanged(path, self.stop_token)
        ):
            raise GuestOwnerError()
        box = self.owner.box
        expected_env = (
            box.maintenance_host_env()
            if self._engine is None
            else migration.engine_environment(box)
        )
        if expected_env != self._engine_env:
            raise GuestOwnerError()
        workspace_service._validate_workspace_identity(box, path, self.data)
        selected, current = box.find_workspace(None, self.data["id"])
        if selected != path or current != self.data or self.owner.data != self.data:
            raise GuestOwnerError()
        if self._engine is not None and (
            runtime_safeguard.current() is not None
            or guarded_resident_record(box, path, current) != self._floor
        ):
            raise GuestOwnerError()

    def pinned_data(self):
        return {**self.data, "container": self._run[0]}

    def _in_original_scope(self):
        held = workspace_service.LIFECYCLE_LOCK.get()
        return (
            type(held) is tuple
            and len(held) == 2
            and held[0] == self.owner.path
            and held[1] is self._lock_file
        )

    def worker_command(self, source):
        box = self.owner.box
        return box.exec_command(
            self.pinned_data(),
            self.worker_arguments(source, box.CONTAINER_OPENCODE),
            isolated_owner_env=self._engine_env,
        )

    def worker_arguments(self, source, binary):
        if self._resident_claimed or self._engine is not None:
            raise GuestOwnerError()
        return [
            "/usr/bin/python3",
            "-I",
            "-S",
            "-B",
            "-c",
            web_named_native_profile.named_native_worker_source(source),
            "guest-proof-lease",
            binary,
            self._version,
        ]

    def claim_gateway(self, identity):
        with self.owner.condition:
            if (
                self._retired
                or self._gateway_claimed
                or identity is None
                or identity is not self._identity
                or not self.owner.ready
                or self.owner.closing
                or self.owner.child is not self._child
            ):
                return False
            self._gateway_claimed = True
            return True

    def _check_run(self, *, deadline=None):
        self._check_local()
        engine = self._engine() if self._engine is not None else None
        if web_named_protocol._running_instance(
            self.owner.box,
            self.data,
            self._run[0],
            env=self._engine_env,
            deadline=deadline,
            **(
                {"engine": engine, "require_passive": True}
                if engine is not None
                else {}
            ),
        ) != self._run or (self._engine is not None and self._engine() != engine):
            raise GuestOwnerError()
        self._check_local()

    def before_spawn(self):
        if (
            self._resident_claimed
            or self._engine is not None
            or self._child is not None
            or self.owner.child is not None
        ):
            raise GuestOwnerError()
        self._check_run()

    def _claim_resident(self):
        """Reserve this prospective guest owner without adopting its exec."""
        owner = self.owner
        if (
            self._resident_claimed
            or not self._in_original_scope()
            or owner._guest_stop_token != self.stop_token
            or owner._guest_proof is not None
            or owner.child is not None
            or self._child is not None
        ):
            raise GuestOwnerError()
        self._resident_claimed = True
        # The existing guest __enter__ refuses a claimed original owner.
        # Do not place the resident exec in any of its legacy child slots.
        owner._guest_proof = self

    def seal(self, raw):
        child = self.owner.child
        if (
            self._resident_claimed
            or self._engine is not None
            or self._identity is not None
            or child is None
            or child.poll() is not None
        ):
            raise GuestOwnerError()
        endpoint, pid = _ready_frame(raw, expected_version=self._version)
        self._check_run()
        if self.owner.child is not child or child.poll() is not None:
            raise GuestOwnerError()
        self._child, self._connection = child, endpoint
        self._identity = GuestOwnerIdentity(
            self.data["id"],
            self._generation,
            *self._run,
            endpoint["url"],
            pid,
            self._version,
        )
        return endpoint

    def before_publish(self):
        verified = False
        try:
            if not self._live(ready=False):
                raise GuestOwnerError()
            self._check_run()
            if not self._live(ready=False):
                raise GuestOwnerError()
            verified = True
        finally:
            if not verified:
                self.retire()

    def _live(self, *, ready=True):
        with self.owner.condition:
            return (
                not self._retired
                and self._identity is not None
                and self.owner._guest_proof is self
                and self.owner.ready is ready
                and not self.owner.closing
                and self.owner.child is self._child
                and self.owner.connection is self._connection
                and self._connection["url"] == self._identity.endpoint
                and self._child.poll() is None
            )

    def current(self, *, deadline=None):
        """Observe the original generation, not foreground lease authority.

        A supplied deadline caps the immutable inspection and is rechecked
        after the other evidence. Failure retires this proof, not the owner.
        """
        observed = None
        try:
            if (deadline is None or monotonic() < deadline) and self._live():
                self._check_run(deadline=deadline)
                if self._live() and (deadline is None or monotonic() < deadline):
                    observed = self._identity
        except (
            self.owner.box.BoxError,
            OSError,
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            RecursionError,
            subprocess.SubprocessError,
        ):
            pass
        finally:
            # Also fence an interrupted check. A success requires the same
            # generation to survive the complete observation.
            if observed is None:
                self.retire()
        return observed

    def retire(self):
        with self.owner.condition:
            self._retired = True

    def studio_release_ready(self):
        launch = self._foreground_studio
        return launch is None or launch.cleanup_verified

    def retire_worker(self, child):
        """Require exact host exec retirement; do not compensate with a kill."""
        if (
            self._resident_claimed
            or (self._child is not None and child is not self._child)
            or child.returncode is not None
            or child.stdin is None
            or child.stdin.closed
            or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL
        ):
            raise GuestOwnerError()
        child.stdin.close()
        opencode_v2_io._wait_exact_child(child, 10)
        if child.returncode != 0:
            raise GuestOwnerError()

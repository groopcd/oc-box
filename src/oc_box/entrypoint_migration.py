"""Replace a stopped legacy container without replacing or initializing its home."""

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
from time import monotonic
from typing import Callable

if __package__:
    from . import (
        guarded_devices,
        history_recovery,
        startup_output,
        workspace_control,
        workspace_identity,
    )
else:
    import guarded_devices
    import history_recovery
    import startup_output
    import workspace_control
    import workspace_identity


FIELD = "entrypoint_conversion"
RECEIPT = "converted_entrypoint"
HOME_IDENTITY = "converted_home_filesystem_identity"
RETIRE = "entrypoint_retirement"
_LABEL = "io.oc-box.entrypoint-conversion"
_MANAGED = "io.oc-box.managed"
_GRACEFUL = "studio-graceful-init"
_HEX = re.compile(r"[0-9a-f]{64}")
_NONCE = re.compile(r"[0-9a-f]{32}")
_GENERATION = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})"
)
_OPTIONS = (
    "NetworkMode",
    "UsernsMode",
    "IDMappings",
    "PidMode",
    "IpcMode",
    "UTSMode",
    "CgroupMode",
    "CgroupParent",
    "CgroupnsMode",
    "CpuPeriod",
    "CpuQuota",
    "CpuShares",
    "CpusetCpus",
    "CpusetMems",
    "Memory",
    "MemorySwap",
    "PidsLimit",
    "SecurityOpt",
    "CapAdd",
    "CapDrop",
    "GroupAdd",
    "ReadonlyRootfs",
    "Runtime",
    "Init",
    "Dns",
    "DnsOptions",
    "DnsSearch",
    "ExtraHosts",
    "ShmSize",
    "OomKillDisable",
)
PENDING = (
    "Legacy container replacement is not complete. No new startup was admitted. "
    "Retry 'oc-box start --convert-legacy-container'; if verification still fails, "
    "keep both resources and get help. Do not reset or purge."
)
RETIRE_PENDING = (
    "Legacy container replacement is waiting for verified startup or retirement. "
    "Do not start the old container, reset, purge, or downgrade."
)
GRACEFUL_PENDING = (
    "Web Studio container replacement is not confirmed. Do not retry startup, "
    "reset, purge, or downgrade. Keep the existing resources and inspect them "
    "from the host."
)
REFUSED = (
    "Cannot verify a standard stopped legacy container and its original private home. "
    "No new startup was admitted. Keep the existing data; do not reset or purge."
)
OFFER_REBUILD = (
    "The stopped container's OS snapshot could not be made. The original container, "
    "project and private conversations are retained. To discard only changes to the "
    "container OS and rebuild tools while keeping the same project and private home, "
    "run 'oc-box start --rebuild-legacy-container'. This is not 'oc-box purge'."
)


class Unverified(ValueError):
    pass


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class GracefulInit:
    """Trusted post-review capability on a single pinned local engine.

    run(*argv, check=..., timeout=...) dispatches on that engine. qualify
    returns this object only while the approved init helper, engine and store
    still match. prove(pending, deadline=...) owns admission and the one
    bounded passive start, mount and TERM-only checks on the same engine; it
    must observe the running generation via pending.recheck. The witness
    neither changes names nor touches the original, registration or history.
    The optional owning_engine is the host-only binding for guarded startup
    after this reviewed conversion, not part of its durable records.
    """

    init_path: str
    run: Callable[..., subprocess.CompletedProcess]
    qualify: Callable[..., "GracefulInit | None"]
    prove: Callable[..., "GracefulInitProof | None"]
    owning_engine: object = None


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class PendingGracefulInit:
    """Exact parked original and staging candidate; no launch authority by name.

    recheck(phase, *, deadline) returns the same candidate's State after
    rechecking both objects and stop intent. Use it under existing admission
    for dispatch, before the one start and before sending TERM to this ID.
    """

    path: Path
    stop_token: str
    workspace_id: str
    source_id: str
    parked_name: str
    candidate_id: str
    stage_name: str
    mounts: tuple[str, str, str, str]
    recheck: Callable[..., dict]


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class GracefulInitProof:
    pending: PendingGracefulInit
    started_at: str
    finished_at: str


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class GracefulReview:
    """A read-only selection for the single owning-start question."""

    workspace_id: str
    project: str
    container_id: str
    _attempt: "Conversion"
    _registration: str
    _source: tuple
    _stop: str | None


def _require(condition):
    if not condition:
        raise Unverified


def _device_binding(nodes):
    if nodes:
        return hashlib.sha256(
            json.dumps(nodes, separators=(",", ":")).encode()
        ).hexdigest()
    return None


def _require_same_devices(record, binding):
    if record.get("device_binding") != binding:
        raise guarded_devices.DeviceError("changed")


def _hash(value):
    return type(value) is str and _HEX.fullmatch(value) is not None


def _image(value):
    ident = value.removeprefix("sha256:") if type(value) is str else None
    _require(_hash(ident))
    return ident


def _stopped(info, statuses):
    state = info.get("State", {})
    return (
        state.get("Status") in statuses
        and all(state.get(key) is False for key in ("Running", "Paused", "Restarting"))
        and not state.get("Dead", False)
        and type(state.get("Pid")) is int
        and state["Pid"] == 0
        and state.get("ConmonPid", 0) == 0
    )


def _generation(value):
    _require(type(value) is str and _GENERATION.fullmatch(value) is not None)
    normalized = re.sub(
        r"\.(\d+)", lambda m: "." + m[1][:6].ljust(6, "0"), value, count=1
    )
    instant = datetime.fromisoformat(
        normalized.removesuffix("Z") + ("+00:00" if normalized.endswith("Z") else "")
    )
    _require(instant.year > 1 and instant.tzinfo is not None)
    return instant


def _stamp(value):
    return (
        type(value) is list
        and len(value) == 2
        and all(type(part) is int and part >= 0 for part in value)
    )


def volume_stamp(path):
    metadata = os.lstat(path)
    _require(stat.S_ISDIR(metadata.st_mode))
    return [metadata.st_dev, metadata.st_ino]


def volume_identity_matches(data, identity, stable=None):
    recorded = data[RECEIPT]["volume"]
    if HOME_IDENTITY not in data:
        return list(identity) == recorded
    return workspace_identity.matches(
        {
            "project_identity": recorded,
            workspace_identity.STABLE_IDENTITY_KEY: data[HOME_IDENTITY],
        },
        identity,
        stable,
    )


def volume_matches(data, path):
    observed = (
        workspace_identity.snapshot(path)
        if HOME_IDENTITY in data
        else (volume_stamp(path), None)
    )
    return volume_identity_matches(data, *observed)


def initialized_volume(volume):
    # Podman may leave both flags set when the original image has no files at
    # the home path. With copy-up still outstanding, no copy-up chown is in
    # progress. For a populated local volume Podman then clears NeedsChown
    # without changing its owner or mode. The replacement MUST use :nocopy,
    # independently checked from its stored create arguments.
    copy = volume.get("NeedsCopyUp", False)
    chown = volume.get("NeedsChown", False)
    if type(copy) is not bool or type(chown) is not bool:
        return False
    if not chown:
        return True
    if not copy:
        return False
    fd = os.open(volume["Mountpoint"], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        with os.scandir(fd) as entries:
            return next(entries, None) is not None
    finally:
        os.close(fd)


def _create_argv(info):
    argv = info["Config"].get("CreateCommand")
    if (
        type(argv) is list
        and 0 < len(argv) <= 256
        and all(type(value) is str for value in argv)
    ):
        return argv
    return None


def no_copy_binding(data, info):
    argv = _create_argv(info)
    binding = f"{data['home_volume']}:{data['home']}:rw,nocopy"
    return (
        argv is not None
        and sum(
            1
            for option, value in zip(argv, argv[1:])
            if option == "--volume" and value == binding
        )
        == 1
    )


def _standard_process_limits(info):
    argv = _create_argv(info)
    if argv is None or any(
        option == "--ulimit" or option.startswith("--ulimit=") for option in argv
    ):
        return False
    # Inspect does not establish whether these values were inherited. Keep the
    # prior refusal of nonstandard rows, but never compare or replay the values.
    limits = info["HostConfig"].get("Ulimits")
    if limits is None:
        return True
    if type(limits) is not list or len(limits) > 2:
        return False
    seen = set()
    for row in limits:
        if (
            type(row) is not dict
            or set(row) != {"Name", "Soft", "Hard"}
            or type(row["Name"]) is not str
        ):
            return False
        name = row["Name"].lower().removeprefix("rlimit_")
        soft, hard = row["Soft"], row["Hard"]
        if (
            name not in ("nofile", "nproc")
            or name in seen
            or not all(
                type(value) is int and 0 <= value < 2**63 for value in (soft, hard)
            )
            or soft > hard
        ):
            return False
        seen.add(name)
    return True


def replacement_matches(data, info):
    record = data.get(RECEIPT)
    return (
        type(record) is dict
        and set(record) == {"id", "bootstrap", "volume"}
        and _hash(record["id"])
        and type(record["bootstrap"]) is bool
        and _stamp(record["volume"])
        and record["id"] == info.get("Id")
    )


def fresh_replacement(data, info):
    """Only a verified conversion can extend guarded admission to a fresh object."""
    return replacement_matches(data, info) and _stopped(info, ("created", "configured"))


def needs_bootstrap(data):
    record = data.get(RECEIPT)
    return type(record) is dict and record.get("bootstrap") is True


def in_progress(data):
    return FIELD in data or RETIRE in data


def graceful_pending(data):
    retirement = data.get(RETIRE)
    intent = retirement.get("intent") if type(retirement) is dict else None
    return any(
        type(row) is dict and row.get("target") == _GRACEFUL
        for row in (data.get(FIELD), intent)
    )


def durable_registry(data):
    return isinstance(data, dict) and (in_progress(data) or RECEIPT in data)


def engine_environment(box):
    """Keep local Podman selectors without forwarding a launcher credential environment."""
    if any(os.environ.get(key) for key in ("CONTAINER_HOST", "CONTAINER_CONNECTION")):
        raise box.BoxError(
            "Legacy replacement requires a local Podman engine selection."
        )
    env = box.maintenance_host_env()
    for key in (
        "CONTAINERS_CONF",
        "CONTAINERS_CONF_OVERRIDE",
        "CONTAINERS_CONF_MODULES",
        "CONTAINERS_STORAGE_CONF",
        "CONTAINERS_STORAGE_CONF_OVERRIDE",
        "STORAGE_DRIVER",
        "STORAGE_OPTS",
    ):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


def require_local_engine(box, env):
    """Prove the forced-local selection is a rootless engine before staged work."""
    try:
        info = json.loads(
            box.podman(
                "--remote=false",
                "info",
                "--format=json",
                capture=True,
                private=True,
                timeout=15,
                env=env,
            ).stdout
        )
        _require(
            info["host"]["serviceIsRemote"] is False
            and info["host"]["security"]["rootless"] is True
        )
    except (OSError, ValueError, KeyError, TypeError, AttributeError, box.BoxError):
        raise box.BoxError(
            "Cannot verify a local rootless Podman engine for this guarded operation."
        ) from None


def running_replacement(info):
    if not isinstance(info, dict) or type(info.get("State")) is not dict:
        return False
    live = info["State"]
    return (
        live.get("Status") == "running"
        and live.get("Running") is True
        and live.get("Paused") is False
        and live.get("Restarting") is False
        and type(live.get("Pid")) is int
        and live["Pid"] > 0
    )


def consent(box, args, data):
    rebuild = getattr(args, "rebuild_legacy_container", False)
    if FIELD in data and not (
        rebuild or getattr(args, "convert_legacy_container", False)
    ):
        raise box.BoxError(PENDING)
    if rebuild or getattr(args, "convert_legacy_container", False):
        return
    if sys.stdin.isatty() and sys.stderr.isatty():
        try:
            print(
                "This older container needs a one-time replacement before guarded startup. "
                "Keep the same project, private conversations and installed OS? [y/N] ",
                file=sys.stderr,
                end="",
                flush=True,
            )
            if input().strip().lower() in ("y", "yes"):
                return
        except EOFError:
            pass
        raise box.BoxError(
            "Legacy container replacement declined. No container was changed."
        )
    raise box.BoxError(
        "Guarded startup refused this older container's PATH-dependent entrypoint. "
        "To replace it without moving the project or private conversations, "
        "run 'oc-box start --convert-legacy-container'. Do not reset or downgrade."
    )


class Conversion:
    """One local, locked swap; only a validated durable intent can be resumed."""

    def __init__(
        self, box, path, data, stop_token, *, env=None, graceful=None, deadline=None
    ):
        self.box, self.path, self.data, self.stop_token = box, path, data, stop_token
        self.env = env
        self.name = data["container"]
        self.home = data["home_volume"]
        self.graceful = graceful
        self.deadline = deadline
        self._graceful_proof = None
        self._graceful_owner = None
        self._graceful_armed = False
        self._reviewed_source = None
        self._review_consumed = False
        self._accepted_stop = None

    def _remaining(self):
        _require(type(self.deadline) in (float, int))
        left = self.deadline - monotonic()
        _require(math.isfinite(left) and left > 0)
        return left

    def _run(self, *args, check=True, timeout=15, env=None):
        if self.graceful is not None:
            _require(env is None and type(self.graceful) is GracefulInit)
            result = self.graceful.run(
                "--remote=false",
                *args,
                check=check,
                timeout=min(timeout, self._remaining()),
            )
            _require(
                type(result) is subprocess.CompletedProcess
                and type(result.returncode) is int
                and (not check or result.returncode == 0)
            )
            self._remaining()
            return result
        selected = self.env if env is None else env
        return self.box.podman(
            "--remote=false",
            *args,
            capture=True,
            private=True,
            check=check,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            **({"env": selected} if selected is not None else {}),
        )

    def _object(self, kind, selector, *, missing=False):
        result = self._run(kind, "inspect", selector, check=False)
        if result.returncode:
            if (
                missing
                and self._run(kind, "exists", selector, check=False).returncode == 1
            ):
                return None
            raise Unverified
        rows = json.loads(result.stdout)
        _require(type(rows) is list and len(rows) == 1 and type(rows[0]) is dict)
        return rows[0]

    def _project(self):
        project = self.box.validate_project(self.data["project"])
        selected, current = self.box.find_workspace(project)
        _require(
            selected == self.path
            and current == self.data
            and workspace_identity.same_project(self.data, project)
        )
        return project

    def _volume(self, mountpoint=None):
        volume = self._object("volume", self.home)
        source = volume["Mountpoint"]
        _require(
            type(source) is str
            and os.path.isabs(source)
            and (mountpoint is None or mountpoint == source)
            and volume["Driver"] == "local"
            and volume["Name"] == self.home
            and not volume.get("Options")
            and volume["Labels"].get(self.box.LABEL) == self.data["id"]
            and initialized_volume(volume)
        )
        return volume_stamp(source)

    def _users(self, *expected):
        result = self._run(
            "ps",
            "--all",
            "--no-trunc",
            "--filter",
            f"volume={self.home}",
            "--format",
            "{{.ID}}",
        )
        _require(sorted(result.stdout.split()) == sorted(expected))

    def _container(self, selector, *, legacy, missing=False, candidate_state="fresh"):
        item = self._object("container", selector, missing=missing)
        if item is None:
            return None
        if not legacy and candidate_state == "running":
            _require(self.graceful is not None and running_replacement(item))
        else:
            state = (
                ("exited", "stopped")
                if legacy or candidate_state == "stopped"
                else ("created", "configured")
            )
            _require(_stopped(item, state))
        _require(_hash(item["Id"]))
        config, host = item["Config"], item["HostConfig"]
        saved = guarded_devices.paths(self.data)
        _require(
            config["Labels"].get(_MANAGED) == "true"
            and config["User"] == "0:0"
            and config["WorkingDir"] == self.box.container_project(self.data)
            and not config.get("StartupHealthCheck")
            and host.get("Privileged") is False
            and host.get("UsernsMode") in (None, "", "host", "private")
            and not any(
                host.get(key)
                for key in (
                    "AutoRemove",
                    "DeviceRequests",
                    "Tmpfs",
                    "PortBindings",
                    "PublishAllPorts",
                    "VolumesFrom",
                    "Links",
                )
            )
            and (saved or not host.get("Devices"))
            and not item.get("Dependencies")
            and not item.get("IsInfra")
            and not item.get("IsService")
            and not item.get("Rootfs")
            and len(item["Mounts"]) == 2
            and _standard_process_limits(item)
        )
        check = (
            history_recovery.legacy_migration_mounts
            if legacy
            else history_recovery.passive_workspace_mounts
        )
        if self.graceful is not None:
            _require(host.get("Init", False) is (not legacy))
            entrypoint, cmd = config.get("Entrypoint"), config.get("Cmd")
            if legacy and (
                entrypoint in ("/bin/sh", ["/bin/sh"])
                and cmd == ["-c", history_recovery.PASSIVE_COMMAND]
            ):
                check = history_recovery.passive_workspace_mounts
            if not legacy:
                argv = _create_argv(item)
                _require(
                    argv is not None
                    and argv.count("--init-path") == 1
                    and ("--init-path", self.graceful.init_path) in zip(argv, argv[1:])
                )
        mounts = check(self.box, self.data, item)
        nodes = (
            guarded_devices.verify(
                self.box, self.data, item, self.env, fresh=not legacy
            )
            if saved
            else ()
        )
        _require(
            (legacy or no_copy_binding(self.data, item))
            and all(
                mount.get("RW") is True
                and not mount.get("SubPath")
                and not {"U", "idmap"}.intersection(mount.get("Options") or ())
                for mount in item["Mounts"]
            )
        )
        # Refuse nonstandard create-time environment rather than copy it into
        # a new image. Credential refresh during later normal startup is separate.
        hostname = config.get("Hostname", "")
        _require(
            all(
                variable == "HOME=" + self.data["home"]
                or variable.startswith("PATH=")
                or variable in ("container=podman", "container=oci")
                or (
                    type(hostname) is str
                    and re.fullmatch(r"[a-zA-Z0-9._-]{1,253}", hostname)
                    and variable == "HOSTNAME=" + hostname
                )
                or re.fullmatch(
                    r"(?:LANG|LANGUAGE|LC_ALL|TERM)=[a-zA-Z0-9_.@:-]{1,64}", variable
                )
                for variable in config["Env"]
            )
        )
        # A previously booted container can report inherited process limits
        # that a freshly created one does not. Replaying those observations as
        # overrides can ask a rootless OCI runtime to raise its own hard limit.
        # Leave inheritance to Podman. The saved cgroup limits still match,
        # and a pending transaction from the old profile stays unadoptable.
        options = [
            "inherit-process-limits",
            *(
                host.get(key)
                for key in _OPTIONS
                if self.graceful is None or key != "Init"
            ),
        ]
        options.append(sorted(item.get("EffectiveCaps") or ()))
        if saved:
            # Keep the existing device-free transaction profile byte-for-byte.
            options.append({"verified_devices": list(saved)})
        return (
            item,
            mounts,
            hashlib.sha256(
                json.dumps(options, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest(),
            _device_binding(nodes),
        )

    def _persist(self, **record):
        updated = {**self.data, FIELD: record}
        self.box.atomic_json(self.path, updated, durable=True)
        self.data.update(updated)
        return record

    def _unchanged(self):
        if not workspace_control.unchanged(self.path, self.stop_token):
            raise self.box.BoxError(
                "Stop was requested during legacy container replacement; no new startup was admitted. "
                + (
                    (GRACEFUL_PENDING if self.graceful is not None else PENDING)
                    if FIELD in self.data or graceful_pending(self.data)
                    else "The original container was not replaced."
                )
            )
        if self.graceful is not None:
            if __package__:
                from . import runtime_safeguard, workspace_service
            else:
                import runtime_safeguard
                import workspace_service
            _require(
                self._graceful_owner is workspace_service.LIFECYCLE_LOCK.get()
                and workspace_service._original_lifecycle_context()
            )
            _require(runtime_safeguard.load(self.box, self.path) is None)
            self._remaining()

    def _qualified(self):
        _require(
            self.graceful.qualify(self.graceful, deadline=self.deadline)
            is self.graceful
        )
        self._remaining()

    def _mutate(self, *args, timeout=15, env=None):
        wait = 15 if self.graceful is None else min(15, self._remaining())
        with workspace_control.admission(self.path, timeout=wait):
            if self.graceful is not None:
                self._qualified()
            self._unchanged()
            return self._run(*args, timeout=timeout, env=env)

    @staticmethod
    def _validated_record(record):
        _require(
            type(record) is dict
            and (set(record) - {"device_binding", "target"})
            == {
                "token",
                "source",
                "base",
                "volume",
                "profile",
                "image",
                "candidate",
                "mode",
            }
            and type(record["token"]) is str
            and _NONCE.fullmatch(record["token"])
            and all(_hash(record[key]) for key in ("source", "base", "profile"))
            and _stamp(record["volume"])
            and ("device_binding" not in record or _hash(record["device_binding"]))
            and (
                "target" not in record
                or (
                    record["target"] == _GRACEFUL
                    and record["mode"] == "snapshot"
                    and "device_binding" not in record
                )
            )
            and (record["image"] is None or _hash(record["image"]))
            and (record["candidate"] is None or _hash(record["candidate"]))
            and (
                record["candidate"] is None
                or (record["image"] and record["candidate"] != record["source"])
            )
            and record["mode"] in ("snapshot", "snapshot-failed", "rebuild")
            and (record["mode"] != "snapshot-failed" or record["image"] is None)
            and (record["mode"] != "rebuild" or record["image"] == record["base"])
        )
        return record

    def _record(self):
        return self._validated_record(self.data.get(FIELD))

    def _source(self, source_id=None):
        self._project()
        item, mounts, profile, devices = self._container(self.name, legacy=True)
        _require(
            (source_id is None or item["Id"] == source_id) and item["Name"] == self.name
        )
        self._users(item["Id"])
        volume = self._volume(mounts[2])
        return (
            item["Id"],
            _image(item["Image"]),
            volume,
            profile,
            devices,
            item["State"].get("StartedAt"),
            item["State"].get("FinishedAt"),
        )

    def _begin(self, source_id):
        _require(_hash(source_id))
        source = self._source(source_id)
        if self._reviewed_source is not None:
            _require(self.graceful is not None and source == self._reviewed_source)
        ident, base, volume, profile, devices, _, _ = source
        record = dict(
            token=secrets.token_hex(16),
            source=ident,
            base=base,
            volume=volume,
            profile=profile,
            image=None,
            candidate=None,
            mode="snapshot",
            **({"device_binding": devices} if devices is not None else {}),
            **({"target": _GRACEFUL} if self.graceful is not None else {}),
        )
        if self.graceful is None:
            self._unchanged()
            return self._persist(**record)
        self._qualified()
        with workspace_control.retirement_gate(
            self.path, timeout=min(2, self._remaining())
        ):
            self._unchanged()
            self._graceful_armed = True  # A failed publication may already be visible.
            return self._persist(**record)

    def _snapshot(self, record, tag, *, rebuild):
        existing = self._object("image", tag, missing=True)
        if rebuild:
            _require(record["mode"] == "snapshot-failed" and existing is None)
            base = self._object("image", record["base"])
            _require(_image(base["Id"]) == record["base"])
            return self._persist(
                **{**record, "image": record["base"], "mode": "rebuild"}
            )
        if existing is None:
            if record["mode"] == "snapshot-failed":
                # This is a new attempt. An interruption must not leave the
                # previous attempt's confirmed failure as rebuild authority.
                self._unchanged()
                record = self._persist(**{**record, "mode": "snapshot"})
            # This can be slow; never hold stop admission behind the commit.
            self._unchanged()
            committed = self._run(
                "commit",
                "--quiet",
                "--pause=false",
                "--include-volumes=false",
                "--change",
                f"LABEL {_LABEL}={record['token']}",
                record["source"],
                tag,
                check=False,
                timeout=600,
            )
            if committed.returncode:
                self._unchanged()
                self._observe(record)
                _require(self.graceful is None)  # No OS-discard fallback for Studio.
                if (
                    committed.returncode > 0
                    and self._object("image", tag, missing=True) is None
                ):
                    self._persist(**{**record, "mode": "snapshot-failed"})
                    raise self.box.BoxError(OFFER_REBUILD) from None
                raise Unverified
            existing = self._object("image", tag)
            _require(_image(committed.stdout.strip()) == _image(existing["Id"]))
        _require(existing["Config"]["Labels"].get(_LABEL) == record["token"])
        return self._persist(
            **{**record, "image": _image(existing["Id"]), "mode": "snapshot"}
        )

    def _names(self, record):
        prefix = "oc-box-entrypoint-" + record["token"]
        return prefix + "-new", prefix + "-old", "localhost/" + prefix

    def _observe(self, record, *, candidate_state="fresh"):
        self._project()
        stage, retired, _ = self._names(record)
        source = self._container(record["source"], legacy=True, missing=True)
        lookup = record["candidate"] or stage
        candidate = self._container(
            lookup, legacy=False, missing=True, candidate_state=candidate_state
        )
        ids = []
        if source:
            item, mounts, profile, devices = source
            _require_same_devices(record, devices)
            _require(
                item["Id"] == record["source"]
                and item["Name"] in (self.name, retired)
                and _image(item["Image"]) == record["base"]
                and profile == record["profile"]
                and self._volume(mounts[2]) == record["volume"]
            )
            ids.append(item["Id"])
        if candidate:
            item, mounts, profile, devices = candidate
            _require_same_devices(record, devices)
            _require(
                record["image"]
                and _image(item["Image"]) == record["image"]
                and item["Name"] in (stage, self.name)
                and item["Id"] != record["source"]
                and (not record["candidate"] or item["Id"] == record["candidate"])
                and item["Config"]["Labels"].get(_LABEL) == record["token"]
                and profile == record["profile"]
                and self._volume(mounts[2]) == record["volume"]
            )
            ids.append(item["Id"])
        old_name = source[0]["Name"] if source else None
        new_name = candidate[0]["Name"] if candidate else None
        # A missing original cannot be accepted during cutover. Its removal
        # is a separate, durable operation after verified passive startup.
        _require(
            (
                old_name == self.name
                and new_name in (None, stage)
                and (new_name is not None or not record["candidate"])
            )
            or (
                old_name == retired
                and record["candidate"]
                and new_name in (stage, self.name)
            )
        )
        for name in (self.name, stage, retired):
            found = self._object("container", name, missing=True)
            expected = next(
                (
                    info[0]["Id"]
                    for info in (source, candidate)
                    if info and info[0]["Name"] == name
                ),
                None,
            )
            _require((found["Id"] if found else None) == expected)
        self._users(*ids)
        return source, candidate

    def _graceful_eligible(self, *, rebuild, review_only=False):
        if __package__:
            from . import runtime_safeguard, workspace_service
        else:
            import runtime_safeguard
            import workspace_service

        held = workspace_service.LIFECYCLE_LOCK.get()
        _require(
            type(self.graceful) is GracefulInit
            and not rebuild
            and self.env is None
            and os.environ.get("OC_BOX_CONTAINER") != "1"
            and held is not None
            and held[0] == self.path
            and workspace_service._original_lifecycle_context()
            and not in_progress(self.data)
            and RECEIPT not in self.data
            and self.data.get("ready") is True
            and not self.data.get("restore_incomplete")
            and runtime_safeguard.release_key(self.data.get("opencode_version"))
            is not None
            and not self.data.get("devices")
            and not self.data.get("podman_args")
        )
        self._graceful_owner = held
        path = self.graceful.init_path
        _require(
            type(path) is str
            and 1 < len(path) <= 4096
            and path.startswith("/")
            and os.path.normpath(path) == path
            and not path.startswith("//")
            and not any(ord(ch) < 32 or ord(ch) == 127 for ch in path)
        )
        if not review_only:
            self._unchanged()
        self._qualified()

    def _graceful_stop_matches(self, item, proof):
        state = item["State"]
        _require(
            _stopped(item, ("exited", "stopped"))
            and state.get("StartedAt") == proof.started_at
            and state.get("FinishedAt") == proof.finished_at
            and state.get("OOMKilled") is False
            and type(state.get("ExitCode")) is int
            and state["ExitCode"] in (0, 143)
        )

    def _prove_graceful(self, record, candidate):
        stage, parked, _ = self._names(record)
        initial = candidate[0]["State"].get("StartedAt")
        generation = None
        active = True

        def recheck(phase, *, deadline):
            nonlocal generation
            _require(
                active
                and deadline == self.deadline
                and (phase == "running" or (phase == "fresh" and generation is None))
            )
            self._unchanged()
            self._qualified()
            source, current = self._observe(record, candidate_state=phase)
            _require(source[0]["Name"] == parked and current[0]["Name"] == stage)
            state = current[0]["State"]
            if phase == "running":
                started = state.get("StartedAt")
                _generation(started)
                _require(started != initial and generation in (None, started))
                generation = started
            self._unchanged()
            return state

        pending = PendingGracefulInit(
            self.path,
            self.stop_token,
            self.data["id"],
            record["source"],
            parked,
            record["candidate"],
            stage,
            candidate[1],
            recheck,
        )
        recheck("fresh", deadline=self.deadline)
        try:
            proof = self.graceful.prove(pending, deadline=self.deadline)
        finally:
            active = False
        _require(
            type(proof) is GracefulInitProof
            and proof.pending is pending
            and generation is not None
            and proof.started_at == generation
            and _generation(proof.started_at) <= _generation(proof.finished_at)
        )
        self._unchanged()
        source, candidate = self._observe(record, candidate_state="stopped")
        _require(source[0]["Name"] == parked and candidate[0]["Name"] == stage)
        self._graceful_stop_matches(candidate[0], proof)
        self._graceful_proof = proof

    def perform(self, source_id, *, rebuild=False):
        _require(RETIRE not in self.data)
        _require(not graceful_pending(self.data))
        if self.graceful is not None:
            self._graceful_eligible(rebuild=rebuild)
        info = json.loads(self._run("info", "--format=json").stdout)
        _require(
            info["host"]["serviceIsRemote"] is False
            and info["host"]["security"]["rootless"] is True
        )
        ident = self.data["id"]
        _require(
            type(ident) is str
            and _NONCE.fullmatch(ident)
            and self.name == "oc-box-" + ident
            and self.home == "oc-box-home-" + ident
        )
        if FIELD not in self.data and rebuild:
            raise self.box.BoxError(
                "Container OS rebuild is available only after a verified snapshot failure."
            )
        record = self._record() if FIELD in self.data else self._begin(source_id)
        source, candidate = self._observe(record)
        stage, retired, tag = self._names(record)
        self._unchanged()
        # A previous replace may have been visible even though its directory
        # fsync failed. Re-establish durability before any engine dispatch.
        record = self._persist(**record)
        if rebuild and record["mode"] != "rebuild":
            _require(record["mode"] == "snapshot-failed")
        if record["image"] is None:
            record = self._snapshot(record, tag, rebuild=rebuild)
            source, candidate = self._observe(record)
        if candidate is None:
            # The verified, stopped source still holds Podman's reference to
            # this exact volume; non-forced removal cannot detach it. This
            # works with engines predating :nocreate. Keep the original
            # through the replacement's verified passive startup as well.
            with guarded_devices.creation_env(
                self.env, guarded_devices.paths(self.data)
            ) as env:
                args = self.box.container_create_args(
                    {**self.data, "container": stage, "image": record["image"]},
                    self.data["project"],
                    conversion=record["token"],
                )
                if self.graceful is not None:
                    _require(args.count("--init") == 1)
                    init = args.index("--init") + 1
                    args = (
                        *args[:init],
                        "--init-path",
                        self.graceful.init_path,
                        *args[init:],
                    )
                created = self._mutate(*args, env=env)
            source, candidate = self._observe(record)
            _require(candidate and candidate[0]["Id"] == created.stdout.strip())
        if not record["candidate"]:
            self._unchanged()
            record = self._persist(**{**record, "candidate": candidate[0]["Id"]})
        if source and source[0]["Name"] == self.name:
            self._mutate("rename", record["source"], retired)
            source, candidate = self._observe(record)
            _require(source and source[0]["Name"] == retired)
        candidate_state = "fresh"
        if self.graceful is not None:
            self._prove_graceful(record, candidate)
            candidate_state = "stopped"
        if candidate[0]["Name"] == stage:
            self._mutate("rename", record["candidate"], self.name)
            source, candidate = self._observe(record, candidate_state=candidate_state)
            _require(candidate[0]["Name"] == self.name)
            if self.graceful is not None:
                self._graceful_stop_matches(candidate[0], self._graceful_proof)
        _require(source and source[0]["Name"] == retired)
        self._unchanged()
        completed = dict(self.data)
        del completed[FIELD]
        completed[RECEIPT] = {
            "id": record["candidate"],
            "bootstrap": record["mode"] == "rebuild",
            "volume": record["volume"],
        }
        completed[RETIRE] = {"intent": record, "authorized": False}
        completed["image"] = record["image"]
        self.box.atomic_json(self.path, completed, durable=True)
        self.data.clear()
        self.data.update(completed)
        if self.graceful is not None:
            with workspace_control.admission(
                self.path, timeout=min(15, self._remaining())
            ):
                self._retire(
                    record["candidate"], after_start=False, proof=self._graceful_proof
                )
            return
        startup_output.line(
            "oc-box: Legacy replacement staged. The original stays stopped until the replacement passes its startup checks."
            + (
                " Baseline tools will be reinstalled."
                if needs_bootstrap(self.data)
                else ""
            ),
            flush=True,
        )

    @classmethod
    def _validated_retirement(cls, data):
        state = data.get(RETIRE)
        _require(
            FIELD not in data
            and type(state) is dict
            and set(state) == {"intent", "authorized"}
            and type(state["authorized"]) is bool
        )
        record = cls._validated_record(state["intent"])
        receipt = data[RECEIPT]
        candidate_id = record["candidate"]
        _require(
            _hash(candidate_id)
            and replacement_matches(data, {"Id": candidate_id})
            and receipt["volume"] == record["volume"]
            and record["image"] == data["image"]
            and receipt["bootstrap"] is (record["mode"] == "rebuild")
            and type(data.get("id")) is str
            and _NONCE.fullmatch(data["id"])
            and data["container"] == "oc-box-" + data["id"]
            and data["home_volume"] == "oc-box-home-" + data["id"]
        )
        return state

    def _verify_retirement(self, candidate_id, *, after_start=False, proof=None):
        self._project()
        info = json.loads(self._run("info", "--format=json").stdout)
        _require(
            info["host"]["serviceIsRemote"] is False
            and info["host"]["security"]["rootless"] is True
        )
        state = self._validated_retirement(self.data)
        record = state["intent"]
        if record.get("target") == _GRACEFUL:
            _require(
                type(proof) is GracefulInitProof
                and self._graceful_proof is proof
                and proof.pending.candidate_id == candidate_id
                and not after_start
            )
            self._qualified()
        else:
            _require(proof is None)
        _require(candidate_id == record["candidate"])
        stage, parked, _ = self._names(record)
        canonical = self._object("container", self.name)
        _require(
            canonical["Id"] == candidate_id
            and canonical["Name"] == self.name
            and _image(canonical["Image"]) == record["image"]
            and canonical["Config"]["Labels"].get(_LABEL) == record["token"]
            and self._object("container", stage, missing=True) is None
        )
        mounts = history_recovery.passive_workspace_mounts(
            self.box, self.data, canonical
        )
        devices = (
            guarded_devices.verify(
                self.box,
                self.data,
                canonical,
                self.env,
                fresh=not after_start and fresh_replacement(self.data, canonical),
            )
            if guarded_devices.paths(self.data)
            else ()
        )
        _require_same_devices(record, _device_binding(devices))
        _require(
            len(canonical["Mounts"]) == 2
            and no_copy_binding(self.data, canonical)
            and self._volume(mounts[2]) == record["volume"]
        )
        if proof is not None:
            self._graceful_stop_matches(canonical, proof)
            checked, _, profile, _ = self._container(
                candidate_id, legacy=False, candidate_state="stopped"
            )
            _require(checked == canonical and profile == record["profile"])
        elif after_start:
            _require(running_replacement(canonical))
        else:
            _require(
                _stopped(canonical, ("created", "configured", "exited", "stopped"))
            )
        source = self._container(record["source"], legacy=True, missing=True)
        alias = self._object("container", parked, missing=True)
        if source is None:
            _require(state["authorized"] and alias is None)
            self._users(candidate_id)
        else:
            item, mounts, profile, devices = source
            _require_same_devices(record, devices)
            _require(
                item["Id"] == record["source"]
                and item["Name"] == parked
                and alias is not None
                and alias["Id"] == record["source"]
                and _image(item["Image"]) == record["base"]
                and profile == record["profile"]
                and self._volume(mounts[2]) == record["volume"]
            )
            self._users(record["source"], candidate_id)
        return state, source is not None

    def retire_started(self, candidate_id):
        """Caller holds both locks and has checked the boot and mount access."""
        self._retire(candidate_id, after_start=True)

    def _retire(self, candidate_id, *, after_start, proof=None):
        state, present = self._verify_retirement(
            candidate_id, after_start=after_start, proof=proof
        )
        # Re-establish durability even if a previous fsync failed after rename.
        self._unchanged()
        updated = {**self.data, RETIRE: {**state, "authorized": True}}
        self.box.atomic_json(self.path, updated, durable=True)
        self.data.update(updated)
        self._unchanged()
        if present:
            # Use only the independently verified parked original's full ID.
            # Never remove the private volume, and never force-stop an object.
            with workspace_control.finish_despite_interrupt():
                self._run("container", "rm", state["intent"]["source"])
        _, present = self._verify_retirement(
            candidate_id, after_start=after_start, proof=proof
        )
        _require(not present)
        self._unchanged()
        completed = dict(self.data)
        del completed[RETIRE]
        self.box.atomic_json(self.path, completed, durable=True)
        self.data.clear()
        self.data.update(completed)
        startup_output.line(
            (
                "oc-box: Web Studio replacement boot, mount and TERM-only stop "
                "checks passed; old container retired."
                if proof is not None
                else "oc-box: Legacy replacement boot and mount checks passed; old container retired."
            ),
            flush=True,
        )


def verify_retirement(
    box, path, data, token, candidate_id, *, after_start=False, env=None
):
    try:
        conversion = Conversion(box, path, data, token, env=env)
        if after_start:
            conversion.retire_started(candidate_id)
        else:
            conversion._verify_retirement(candidate_id)
    except guarded_devices.DeviceError as exc:
        raise box.BoxError(f"{exc} {RETIRE_PENDING}") from None
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        IndexError,
        box.BoxError,
    ):
        raise box.BoxError(RETIRE_PENDING) from None


def retirement_target(box, data):
    """Validate marker/receipt agreement without touching Podman or credentials."""
    if graceful_pending(data):
        raise box.BoxError(GRACEFUL_PENDING)
    try:
        return Conversion._validated_retirement(data)["intent"]["candidate"]
    except (ValueError, KeyError, TypeError, AttributeError):
        raise box.BoxError(RETIRE_PENDING) from None


def stop_staged(box, data, *, env=None, guarded_candidate=None):
    """Stop only a verified canonical replacement and positively confirm it is stopped."""
    candidate = retirement_target(box, data)
    options = {"env": env if env is not None else engine_environment(box)}
    stopped = ("created", "configured", "exited", "stopped")

    def inspected():
        info = box.inspect_owned(
            {**data, "container": candidate}, local_only=True, **options
        )
        _require(
            isinstance(info, dict)
            and info.get("Id") == candidate
            and info.get("Name") == data["container"]
            and replacement_matches(data, info)
        )
        return info

    try:
        with history_recovery.budget(25):
            _require(guarded_candidate is None or guarded_candidate == candidate)
            require_local_engine(box, options["env"])
            info = inspected()
            if _stopped(info, stopped):
                return
            # A start that was cut off holds a process without running.
            _require(
                running_replacement(info)
                or info["State"].get("Status") == "initialized"
            )
            box.podman(
                "--remote=false",
                "stop",
                "--time",
                "10",
                candidate,
                capture=True,
                private=True,
                timeout=15,
                **options,
            )
            _require(_stopped(inspected(), stopped))
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        IndexError,
        box.BoxError,
    ):
        raise box.BoxError(
            "Could not verify the staged replacement stopped; no substitute was stopped."
        ) from None


def _registration(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False)


def review_graceful(box, path, data, graceful, *, deadline):
    """Prepare a stopped-source review without publishing control or intent."""
    try:
        stopped = workspace_control.observe(path)
        attempt = Conversion(
            box, path, data, stopped, graceful=graceful, deadline=deadline
        )
        attempt._graceful_eligible(rebuild=False, review_only=True)
        info = json.loads(attempt._run("info", "--format=json").stdout)
        _require(
            info["host"]["serviceIsRemote"] is False
            and info["host"]["security"]["rootless"] is True
        )
        source = attempt._source()
        attempt._qualified()
        _require(workspace_control.observe(path) == stopped)
        return GracefulReview(
            data["id"],
            data["project"],
            source[0],
            attempt,
            _registration(data),
            source,
            stopped,
        )
    except (box.BoxError, OSError, ValueError, KeyError, TypeError, AttributeError):
        return None  # No effect dispatched; preserve ordinary owning start.


def accept_graceful(review):
    """Bind the accepted optional review's exact stop baseline to conversion."""
    _require(type(review) is GracefulReview)
    attempt = review._attempt
    _require(
        type(attempt) is Conversion
        and not attempt._review_consumed
        and attempt._accepted_stop is None
        and _registration(attempt.data) == review._registration
    )
    attempt._qualified()
    _require(attempt._source(review.container_id) == review._source)
    attempt._qualified()
    token = workspace_control.capture_reviewed(attempt.path, review._stop)
    attempt._accepted_stop = token
    return token


def convert(
    box,
    path,
    data,
    token,
    source_id,
    *,
    rebuild=False,
    env=None,
    graceful=None,
    deadline=None,
    review=None,
):
    if graceful_pending(data):
        raise box.BoxError(GRACEFUL_PENDING)
    attempt = None

    def graceful_error():
        return box.BoxError(
            GRACEFUL_PENDING
            if attempt is not None and attempt._graceful_armed
            else REFUSED
        )

    try:
        if guarded_devices.paths(data):
            env = env if env is not None else engine_environment(box)
            if "CONTAINERS_CONF_OVERRIDE" in env:
                raise guarded_devices.DeviceError("override")
        attempt = Conversion(
            box, path, data, token, env=env, graceful=graceful, deadline=deadline
        )
        if review is not None:
            _require(
                type(review) is GracefulReview
                and type(review._attempt) is Conversion
                and not review._attempt._review_consumed
                and review._attempt.box is box
                and review._attempt.path == path
                and review._attempt.data is data
                and review._attempt.graceful is graceful
                and review._attempt.deadline == deadline
                and review._attempt._accepted_stop is not None
                and review._attempt._accepted_stop == token
                and review.container_id == source_id
                and _registration(data) == review._registration
            )
            review._attempt._qualified()
            review._attempt._review_consumed = True
            attempt._reviewed_source = review._source
        attempt.perform(source_id, rebuild=rebuild)
    except guarded_devices.DeviceError as exc:
        detail = f" {PENDING}" if FIELD in data else ""
        raise box.BoxError(f"{exc}{detail}") from None
    except box.BoxError as exc:
        if graceful is not None:
            raise graceful_error() from None
        if str(exc).startswith(
            ("Stop was requested", OFFER_REBUILD, "Container OS rebuild")
        ):
            raise
        raise box.BoxError(PENDING if FIELD in data else REFUSED) from None
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError):
        if graceful is not None:
            raise graceful_error() from None
        raise box.BoxError(PENDING if FIELD in data else REFUSED) from None
    except KeyboardInterrupt:
        if graceful is not None and attempt is not None and attempt._graceful_armed:
            try:
                startup_output.line(GRACEFUL_PENDING, file=sys.stderr, flush=True)
            except OSError:
                pass
        raise
    except Exception:
        if graceful is None:
            raise
        raise graceful_error() from None

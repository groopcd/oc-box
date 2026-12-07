"""Detached, read-only host observation for a verified workspace registry."""

from contextlib import ExitStack
from dataclasses import dataclass
import fcntl
import os
from pathlib import Path
import select
import shutil
import stat
import subprocess
import sys
import threading
import time

if __package__:
    from . import (
        history_overlap_domains,
        logs_cli,
        runtime_safeguard,
        status_report,
        workspace_control,
        workspace_identity,
        workspace_podman,
        workspace_uninstall as registry,
    )
else:
    import history_overlap_domains
    import logs_cli
    import runtime_safeguard
    import status_report
    import workspace_control
    import workspace_identity
    import workspace_podman
    import workspace_uninstall as registry


_OBSERVER_LOCK = ".resource-observer.lock"
_WORKSPACE_LOCK = ".resource-monitor.lock"
_SAMPLE_INTERVAL = 1.0
_DISCOVERY_INTERVAL = 10.0
_IDLE_SECONDS = 30.0
_DISCOVERY_SECONDS = 8.0
# Give two warm local info reads most of one second, reserving the rest for
# transport cleanup and acknowledgment. Only a failed launch needs a reap wait.
_START_SECONDS = 1.0
_REAP_SECONDS = 0.25
_RETRY_DELAYS = (1.0, 2.0, 4.0)
_BATCH = 16
_SYSTEM_PATH = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
_ENV_KEYS = frozenset(
    (
        "HOME",
        "USER",
        "LOGNAME",
        "XDG_RUNTIME_DIR",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
        "DBUS_SESSION_BUS_ADDRESS",
    )
)
_XDG_SEARCH = frozenset(("XDG_CONFIG_DIRS", "XDG_DATA_DIRS"))
_ENGINE_KEYS = _ENV_KEYS | _XDG_SEARCH | {"PATH", "LC_ALL", "LANG"}
_INFO = ("info", "--format", "json")
_PS = (
    "ps",
    "--no-trunc",
    "--filter",
    "status=running",
    "--filter",
    "label=io.oc-box.managed=true",
    "--format",
    "{{.ID}} {{.Names}}",
)
_FIELDS = (
    ".ID",
    ".Name",
    ".State.Status",
    ".State.Running",
    ".State.Paused",
    ".State.Restarting",
    ".State.Dead",
    ".State.StartedAt",
    ".State.Pid",
    ".State.CgroupPath",
    '(index .Config.Labels "io.oc-box.workspace")',
    '(index .Config.Labels "io.oc-box.managed")',
    ".Mounts",
)
_INSPECT_FORMAT = "[" + ",".join("{{json " + field + "}}" for field in _FIELDS) + "]"
_INSPECT = ("container", "inspect", "--format", _INSPECT_FORMAT, "--")


class _Unavailable(ValueError):
    """The observer cannot verify its local scope."""


class _RetryInventory(RuntimeError):
    """A bounded native command failed without losing its pinned binding."""


def _require(condition):
    if not condition:
        raise _Unavailable()


def _environment(box):
    policy = workspace_podman
    _require(
        not (os.environ.keys() & (policy._ROUTING_NAMES - _XDG_SEARCH))
        and not any(key.startswith(policy._ROUTING_PREFIXES) for key in os.environ)
    )
    ordinary = box.maintenance_host_env()
    _require(not any(key.startswith(policy._ROUTING_PREFIXES) for key in ordinary))
    executable = shutil.which("podman", path=ordinary.get("PATH", _SYSTEM_PATH))
    _require(executable is not None)
    environment = {key: ordinary[key] for key in _ENV_KEYS if key in ordinary}
    for key in _XDG_SEARCH & os.environ.keys():
        value = os.environ[key]
        _require(
            len(value) <= 16_384
            and value.isprintable()
            and all(not item or item.startswith("/") for item in value.split(":"))
        )
        environment[key] = value
    environment.update(PATH=_SYSTEM_PATH, LC_ALL="C", LANG="C")
    return Path(executable).resolve(strict=True), environment


def _pin_root(stack, path, uid):
    _require(registry._path(str(path)) and str(path) != "/")
    return workspace_podman._pin(stack, str(path), uid, owner=uid, directory=True)


def _check_lock(root, lock):
    root.recheck()
    workspace_control._same_file(root.fd, _OBSERVER_LOCK, lock)
    _require(os.fstat(lock).st_size == 0)


def _try_lock(lock):
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except BlockingIOError:
        return False


def _open_lock(root):
    try:
        return workspace_control._open_file(root.fd, _OBSERVER_LOCK, write=True)
    except FileNotFoundError:
        try:
            return workspace_control._open_file(
                root.fd, _OBSERVER_LOCK, write=True, create=True
            )
        except FileExistsError:
            return workspace_control._open_file(root.fd, _OBSERVER_LOCK, write=True)


def _spawn(root, lock, executable, environment):
    read_end, ready = os.pipe2(os.O_CLOEXEC)
    started = time.monotonic()
    deadline = started + _START_SECONDS
    binding_deadline = int((started + _START_SECONDS * 0.8) * 1_000_000_000)
    process = None
    accepted = False
    try:
        try:
            process = subprocess.Popen(
                (
                    sys.executable,
                    "-E",
                    "-s",
                    "-S",
                    "-B",
                    str(Path(__file__).resolve()),
                    str(executable),
                    str(lock),
                    str(ready),
                    str(binding_deadline),
                ),
                cwd="/",
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                pass_fds=(lock, ready),
            )
        finally:
            os.close(ready)
        # poll also handles high fd numbers in a launcher with many clients.
        poll = select.poll()
        poll.register(read_end, select.POLLIN)
        remaining = max(0, int((deadline - time.monotonic()) * 1000))
        readable = bool(poll.poll(remaining))
        _check_lock(root, lock)
        accepted = readable and os.read(read_end, 1) == b"1"
        return accepted
    finally:
        os.close(read_end)
        if process is not None:
            if not accepted:
                # This exact child has not published readiness. Reap an early
                # refusal synchronously; kill only a still-live failed start.
                if process.poll() is None:
                    process.kill()
                try:
                    process.wait(timeout=_REAP_SECONDS)
                except subprocess.TimeoutExpired:
                    pass
            if process.returncode is None:
                try:
                    threading.Thread(
                        target=process.wait, name="oc-box-observer-reap", daemon=True
                    ).start()
                except RuntimeError:
                    process.kill()
                    process.wait(timeout=_REAP_SECONDS)
                    raise


def ensure(box, workspace_path):
    """Start or reuse one observer for this launch's existing state root.

    Called after a normal owning launch verifies the running workspace. True
    means another launch holds the scope lock or this observer verified its engine.
    False is a best-effort observation refusal, independent of lifecycle.
    """
    try:
        uid = workspace_podman._host_uid(os.environ)
        with ExitStack() as stack:
            root = _pin_root(stack, box.state_root(), uid)
            path = Path(workspace_path)
            ident = path.parent.name
            _require(
                registry._WORKSPACE_ID.fullmatch(ident)
                and path == Path(root.path) / "workspaces" / ident / "workspace.json"
            )
            with registry._child_directory(
                root.fd, "workspaces", root.stamp[2], owned=True
            ) as (directory, _):
                registry._read_record(directory, ident, root.stamp[2], root.path)
            executable, environment = _environment(box)
            lock = _open_lock(root)
            stack.callback(os.close, lock)
            _check_lock(root, lock)
            if not _try_lock(lock):
                return True
            environment["OC_BOX_STATE_HOME"] = root.path
            return _spawn(root, lock, executable, environment)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return False


class _Engine:
    """Use only the bounded local info, running catalog and exact-ID inspect."""

    def __init__(self, stack, executable, uid, environment, deadline):
        policy = workspace_podman
        self.binary = policy._pin(stack, str(executable), uid, owner=0, directory=False)
        _require(
            self.binary.stamp[4] & 0o111
            and not self.binary.stamp[4] & 0o6000
            and policy._read_pin(self.binary, 4) == b"\x7fELF"
        )
        self.environment = environment
        self.roots = ()
        self.scope = self.profile(deadline)
        self.roots = tuple(
            policy._pin(stack, path, uid, owner=uid, directory=True)
            for path in self.scope[:3]
        )
        self.check(deadline)

    def _query(self, argv, deadline, limit):
        policy = workspace_podman
        pins = (self.binary, *self.roots)
        for pin in pins:
            pin.recheck()
        try:
            code, raw = policy._capture_pinned(
                self.binary,
                ("--remote=false", *argv),
                self.environment,
                deadline,
                limit,
                command_seconds=3,
                detach_terminal=True,
            )
        except policy.InventoryError as error:
            if error.reason == "engine-timeout":
                raise _RetryInventory() from None
            raise
        finally:
            # A timeout must not conceal a changed executable or store. The
            # transport's unreaped-child and output-limit refusals stay hard.
            for pin in pins:
                pin.recheck()
        if code:
            # Includes a container disappearing between ps and inspect. A
            # native failure is not an authoritative empty snapshot.
            raise _RetryInventory()
        return raw

    def profile(self, deadline):
        data = self._query(_INFO, deadline, 256 * 1024)
        value = workspace_podman._json(data)
        host, store = value["host"], value["store"]
        _require(
            host["serviceIsRemote"] is False
            and host["security"]["rootless"] is True
            and host["cgroupVersion"] == "v2"
            and store.get("transientStore", False) is False
        )
        return tuple(
            store[key]
            for key in ("graphRoot", "runRoot", "volumePath", "graphDriverName")
        ) + (store.get("graphOptions"), store.get("configFile"))

    def check(self, deadline):
        _require(self.profile(deadline) == self.scope)

    def running(self, names, deadline):
        _require(
            0 < len(names) <= registry.MAX_WORKSPACES
            and all(registry._WORKSPACE_CONTAINER.fullmatch(name) for name in names)
        )
        suffixes = "|".join(name.removeprefix("oc-box-") for name in sorted(names))
        data = self._query(
            (*_PS, "--filter", f"name=^oc-box-({suffixes})$"), deadline, 32 * 1024
        )
        _require(not data or data.endswith(b"\n"))
        found, ids = {}, set()
        for row in data.decode("ascii").splitlines():
            container, name = row.split(" ")
            if name in names:
                _require(
                    registry._ENGINE_ID.fullmatch(container)
                    and name not in found
                    and container not in ids
                )
                found[name] = container
                ids.add(container)
        return found

    def inspect(self, ids, deadline):
        _require(
            0 < len(ids) <= _BATCH
            and all(registry._ENGINE_ID.fullmatch(ident) for ident in ids)
        )
        raw = self._query((*_INSPECT, *ids), deadline, 512 * 1024)
        _require(raw.endswith(b"\n"))
        rows = {}
        for line in raw.splitlines():
            row = workspace_podman._json(line)
            _require(
                type(row) is list
                and len(row) == len(_FIELDS)
                and type(row[0]) is str
                and row[0] in ids
                and row[0] not in rows
            )
            rows[row[0]] = row
        _require(len(rows) == len(ids))
        return rows


@dataclass(frozen=True)
class _Target:
    registration: registry.Registration
    container: str
    started_at: str
    pid: int
    cgroup: str
    start_ticks: int
    saved: dict

    @property
    def generation(self):
        return self.container, self.started_at, self.pid, self.cgroup, self.start_ticks


def _saved_limits(data):
    try:
        cpu = status_report.number(float(data.get("cpus") or 0))
    except (TypeError, ValueError, OverflowError):
        cpu = None
    try:
        memory = status_report.memory_limit(data.get("memory", ""))
    except (ValueError, OverflowError):
        memory = None
    return {
        "tasks": data.get("pids"),
        "cpu": int(cpu * 1000) if cpu is not None and 0 < cpu < 10**6 else None,
        "memory": memory,
        "swap": data.get("swap"),
    }


def _target(box, path, registration, data, row):
    (
        container,
        name,
        status,
        running,
        paused,
        restarting,
        dead,
        started,
        pid,
        cgroup,
        owner,
        managed,
        mounts,
    ) = row
    _require(
        name == registration.container_name
        and owner == registration.workspace_id
        and managed == "true"
        and status == "running"
        and running is True
        and paused is False
        and restarting is False
        and dead is False
        and workspace_podman._creation_time(started)
        and type(pid) is int
        and 1 < pid < 2**31
        and registry._path(cgroup)
        and any(
            part in (container, f"libpod-{container}", f"libpod-{container}.scope")
            for part in cgroup.split("/")
        )
        and type(mounts) is list
        and len(mounts) <= registry.MAX_MOUNTS
        and all(type(mount) is dict for mount in mounts)
    )
    project, home = (
        [mount for mount in mounts if mount.get("Destination") == destination]
        for destination in (registration.container_project, registration.home)
    )
    _require(
        len(project) == len(home) == 1
        and project[0].get("Type") == "bind"
        and project[0].get("Source") == registration.project
        and home[0].get("Type") == "volume"
        and home[0].get("Name") == registration.home_volume
    )
    guard = runtime_safeguard.load(box, path)
    _require(
        guard is None
        or (guard.container, guard.volume) == (container, registration.home_volume)
    )
    project = box.validate_project(registration.project)
    _require(str(project) == registration.project)
    with ExitStack() as stack:
        fd = logs_cli._open_registry_root(project)
        stack.callback(os.close, fd)
        marker = os.open(
            box.MARKER, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd
        )
        stack.callback(os.close, marker)
        _require(stat.S_ISREG(os.fstat(marker).st_mode))
        with open(f"/proc/self/fd/{marker}", "rb") as stream:
            raw = stream.read(129)
        identity, stable = workspace_identity.snapshot_fd(fd)
        current = project.lstat()
        _require(
            len(raw) <= 128
            and raw.decode("ascii").strip() == owner
            and workspace_identity.matches(data, identity, stable)
            and stat.S_ISDIR(current.st_mode)
            and identity == [current.st_dev, current.st_ino]
        )
    return _Target(
        registration,
        container,
        started,
        pid,
        cgroup,
        history_overlap_domains.observe_process_start(pid),
        _saved_limits(data),
    )


def _discover(box, root, engine):
    deadline = time.monotonic() + _DISCOVERY_SECONDS
    with registry._child_directory(
        root.fd, "workspaces", root.stamp[2], owned=True
    ) as (directory, stamp):
        names = {}
        with os.scandir(directory) as entries:
            for index, entry in enumerate(entries, 1):
                _require(index <= registry.MAX_WORKSPACES)
                if registry._WORKSPACE_ID.fullmatch(entry.name):
                    names["oc-box-" + entry.name] = entry.name
        if not names:
            return ()
        engine.check(deadline)
        running = engine.running(names, deadline)
        pairs = tuple(sorted(running.items()))
        found = []
        for start in range(0, len(pairs), _BATCH):
            batch = pairs[start : start + _BATCH]
            rows = engine.inspect(tuple(container for _, container in batch), deadline)
            witnesses = {}
            for name, container in batch:
                if container not in rows:
                    continue
                ident = names[name]
                path = Path(root.path) / "workspaces" / ident / "workspace.json"
                try:
                    record, data = registry._read_record(
                        directory, ident, root.stamp[2], root.path, include_data=True
                    )
                    witnesses[container] = _target(
                        box, path, record, data, rows[container]
                    )
                except (OSError, ValueError, RuntimeError, box.BoxError):
                    continue
            if witnesses:
                # Bind the kernel process-start witness between two matching
                # native inspections, including the exact run timestamp.
                after = engine.inspect(tuple(witnesses), deadline)
                found.extend(
                    target
                    for container, target in witnesses.items()
                    if after.get(container) == rows[container]
                )
        engine.check(deadline)
        root.recheck()
        with registry._child_directory(
            root.fd, "workspaces", root.stamp[2], owned=True
        ) as (_, current):
            _require(current == stamp)
    return tuple(found)


def _check_registration(root, target):
    record = target.registration
    with (
        registry._child_directory(root.fd, "workspaces", root.stamp[2], owned=True) as (
            directory,
            _,
        ),
        registry._child_directory(
            directory, record.workspace_id, root.stamp[2], owned=True
        ) as (workspace, stamp),
    ):
        current = os.stat("workspace.json", dir_fd=workspace, follow_symlinks=False)
        _require(
            stamp == record.directory_stamp
            and registry._file_stamp(current) == record.record_stamp
        )


def _observe(root, target, previous, sampler, monitor):
    path = (
        Path(root.path)
        / "workspaces"
        / target.registration.workspace_id
        / "workspace.json"
    )
    try:
        _check_registration(root, target)
        lock, identity = workspace_control._acquire_workspace_gate(
            path, _WORKSPACE_LOCK, 0
        )
        try:
            _check_registration(root, target)
            sample = sampler.sample(
                target.container, target.started_at, target.pid, target.cgroup, previous
            )
            _require(
                sample["state"]["identity"][:2] == [target.pid, target.start_ticks]
            )
            try:
                caps = monitor.read_policy(path)
            except (OSError, ValueError):
                caps = {}
            prior = monitor.read_status(
                path, target.container, target.started_at, allow_stale=True
            )
            # Saved policy stays visible; only the owning worker may act.
            rows = {
                name: dict(
                    row,
                    saved=target.saved.get(name),
                    mode="auto" if name in caps else "off",
                    ceiling=caps.get(name),
                )
                for name, row in sample["resources"].items()
            }
            # Preserve the last generation-bound action, including unverified
            # outcomes that continue to fence new owners.
            value = monitor._public(
                dict(sample, resources=rows, action=(prior or {}).get("action")),
                target.container,
                target.started_at,
            )
            if value is not None:
                root.recheck()
                _check_registration(root, target)
                workspace_control._check_workspace_gate(
                    path, _WORKSPACE_LOCK, lock, identity
                )
                durable = value.get("action", {}).get("outcome") == "unverified"
                monitor._publish(path, value, durable=durable)
            return sample
        finally:
            os.close(lock)
    except (OSError, ValueError, sampler.SampleUnavailable):
        return None


def _run(box, root, lock, engine, sampler, monitor):
    targets, previous = (), {}
    next_discovery, cursor, failures, idle_since = 0.0, 0, 0, None
    while True:
        tick = time.monotonic()
        _check_lock(root, lock)
        if tick >= next_discovery:
            try:
                targets = _discover(box, root, engine)
                now = time.monotonic()
                if (
                    not targets
                    and idle_since is not None
                    and now - idle_since >= _IDLE_SECONDS
                ):
                    targets = _finish_idle(box, root, lock, engine)
                    if not targets:
                        return
                if targets:
                    idle_since = None
                elif idle_since is None:
                    idle_since = now
            except _RetryInventory:
                # Do not publish from an old catalog or count an unknown
                # inventory as empty. Retry only with this same bound engine.
                targets, previous = (), {}
                idle_since = None
                if failures >= len(_RETRY_DELAYS):
                    return
                next_discovery = time.monotonic() + _RETRY_DELAYS[failures]
                failures += 1
            else:
                failures = 0
                previous = {
                    target.generation: previous.get(target.generation)
                    for target in targets
                }
                next_discovery = time.monotonic() + _DISCOVERY_INTERVAL
        end = time.monotonic() + _SAMPLE_INTERVAL
        for _ in targets:
            target = targets[cursor % len(targets)]
            cursor += 1
            previous[target.generation] = _observe(
                root, target, previous[target.generation], sampler, monitor
            )
            if time.monotonic() >= end:
                break
        time.sleep(max(0.0, end - time.monotonic()))


def _finish_idle(box, root, lock, engine):
    # An owning launch that saw us just before idle shutdown must not be
    # missed. Recheck after unlocking; only the lock owner may retry or publish.
    fcntl.flock(lock, fcntl.LOCK_UN)
    try:
        targets = _discover(box, root, engine)
    except _RetryInventory:
        if _try_lock(lock):
            _check_lock(root, lock)
            raise
        return ()
    if not targets or not _try_lock(lock):
        return ()
    _check_lock(root, lock)
    return targets


def _main(executable, lock, ready, binding_deadline):
    try:
        with ExitStack() as stack:
            try:
                # Podman cannot inherit the observer ownership or handshake.
                # The launcher owns the same open lock description at spawn.
                os.set_inheritable(lock, False)
                os.set_inheritable(ready, False)
                uid = workspace_podman._host_uid(os.environ)
                import oc_box as box
                import resource_monitor
                import resource_sampler

                root = _pin_root(stack, os.environ["OC_BOX_STATE_HOME"], uid)
                _require(str(box.state_root()) == root.path)
                _check_lock(root, lock)
                _require(_try_lock(lock))
                environment = {
                    key: os.environ[key] for key in _ENGINE_KEYS & os.environ.keys()
                }
                deadline = binding_deadline / 1_000_000_000
                engine = _Engine(stack, executable, uid, environment, deadline)
                _check_lock(root, lock)
                _require(time.monotonic() < deadline)
                os.write(ready, b"1")
            finally:
                os.close(ready)
            _run(box, root, lock, engine, resource_sampler, resource_monitor)
        return 0
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        ImportError,
        RecursionError,
        _RetryInventory,
    ):
        return 1


if __name__ == "__main__":
    if len(sys.argv) != 5 or not all(
        0 < len(item) <= 20 and item.isascii() and item.isdecimal()
        for item in sys.argv[2:]
    ):
        raise SystemExit(1)
    raise SystemExit(_main(Path(sys.argv[1]), *(int(item) for item in sys.argv[2:])))

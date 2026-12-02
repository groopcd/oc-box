"""Host-side resource monitoring and explicitly authorized limit increases."""

from contextlib import contextmanager, nullcontext
import errno
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import subprocess
import threading
import time

if __package__:
    from . import (
        guarded_devices,
        history_overlap_domains,
        workspace_control,
        workspace_preferences,
    )
else:
    import guarded_devices
    import history_overlap_domains
    import workspace_control
    import workspace_preferences


_POLICY = "resource-policy.json"
_POLICY_LOCK = ".resource-policy.lock"
_PRESSURE = "resource-pressure.json"
_PRESSURE_LOCK = ".resource-pressure.lock"
_OWNER_STOP_TOKEN = "owner_stop_token"
_RUN_LOCK = ".resource-monitor.lock"
_RESOURCES = ("tasks", "memory", "swap", "cpu")
_STEPS = {"tasks": 512, "cpu": 500, "memory": 1024**3, "swap": 1024**3}
_LEVELS = frozenset(("healthy", "warning", "critical", "unavailable"))
_OUTCOMES = frozenset(("applied", "unavailable", "unverified", "ceiling", "reserve"))
_FIELDS = (
    "used",
    "limit",
    "headroom",
    "increase_room",
    "peak",
    "denials",
    "new_denials",
    "saved",
    "ceiling",
)
_GUEST_FIELDS = ("used", "limit", "headroom", "peak", "denials", "level")
_LIMIT_KINDS = ("finite", "unlimited", "unknown")
_ID = re.compile(r"[a-f0-9]{64}\Z")
_STARTED = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})\Z"
)
_MAX = 2**53 - 1
_POLICY_MAX = {"tasks": 2**31 - 1, "cpu": 2**31 - 1, "memory": _MAX, "swap": _MAX}
_COOLDOWN = 30
_FRESH = 5


class PolicyError(workspace_preferences.PreferenceError):
    """Fixed diagnostic for unsafe, corrupt or unverified host policy."""


def _directory(path):
    return workspace_preferences._directory(path, Path(path).parent.name)


def _checked_caps(value):
    if not isinstance(value, dict) or set(value) - _STEPS.keys():
        raise PolicyError("Invalid resource policy.")
    if any(
        type(cap) is not int or not 0 < cap <= _POLICY_MAX[name]
        for name, cap in value.items()
    ):
        raise PolicyError("Invalid resource ceiling.")
    return value


def _policy(directory):
    raw, info = workspace_preferences._read_file(
        directory, _POLICY, private=True, maximum=1024
    )
    if raw is None:
        return {}, info
    value = workspace_preferences._decode(raw)
    if (
        not isinstance(value, dict)
        or set(value) != {"version", "ceilings"}
        or type(value["version"]) is not int
        or value["version"] != 1
    ):
        raise PolicyError("Unsupported resource policy.")
    return _checked_caps(value["ceilings"]), info


def save_policy(path, changes):
    """Save only explicit host policy, independently of native client state."""
    updates = {name: cap for name, cap in changes.items() if cap is not None}
    _checked_caps(updates)
    if set(changes) - _STEPS.keys():
        raise PolicyError("Invalid resource policy.")
    try:
        with _directory(path) as directory, _budget(path) as allowed:
            if not allowed:
                raise PolicyError(
                    "A host resource update is in progress; retry this save."
                )
            with workspace_preferences._locked(directory, _POLICY_LOCK) as lock:
                old, info = _policy(directory)
                policy = {name: cap for name, cap in old.items() if name not in changes}
                policy.update(updates)
                if old != policy:
                    workspace_preferences._write(
                        directory,
                        lock,
                        {"version": 1, "ceilings": policy},
                        info,
                        name=_POLICY,
                        lock_name=_POLICY_LOCK,
                    )
                return policy
    except PolicyError:
        raise
    except (OSError, workspace_preferences.PreferenceError):
        raise PolicyError("Resource policy could not be verified.") from None


def read_policy(path):
    with _directory(path) as directory:
        policy, _ = _policy(directory)
        directory.check()
        return policy


def _number(value):
    return value if type(value) is int and 0 <= value <= _MAX else None


def _public(value, container, started_at):
    """Project onto a small display-only schema; never forward engine data."""
    if (
        not isinstance(value, dict)
        or value.get("version") != 1
        or value.get("container") != container
        or value.get("started_at") != started_at
        or not isinstance(container, str)
        or not _ID.fullmatch(container)
        or not isinstance(started_at, str)
        or not _STARTED.fullmatch(started_at)
        or not isinstance(value.get("resources"), dict)
        or not isinstance(value.get("status"), str)
        or value["status"] not in _LEVELS
    ):
        return None
    observed = value.get("observed_at")
    if type(observed) not in (int, float) or not math.isfinite(observed):
        return None
    resources = {}
    for name in _RESOURCES:
        item = value["resources"].get(name)
        if not isinstance(item, dict):
            continue
        level = item.get("level")
        if not isinstance(level, str) or level not in _LEVELS:
            continue
        resources[name] = {field: _number(item.get(field)) for field in _FIELDS}
        resources[name]["level"] = level
        kind = item.get("limit_kind")
        if kind in _LIMIT_KINDS:
            resources[name]["limit_kind"] = kind
        scope = item.get("denial_scope")
        if scope in ("local", "unattributed", "unavailable"):
            resources[name]["denial_scope"] = scope
        if item.get("subgroup_denial") is True:
            resources[name]["subgroup_denial"] = True
        if name == "cpu" and type(item.get("limit_exact")) is bool:
            resources[name]["limit_exact"] = item["limit_exact"]
        resources[name]["mode"] = "auto" if item.get("mode") == "auto" else "off"
    result = {
        "version": 1,
        "container": container,
        "started_at": started_at,
        "observed_at": observed,
        "status": value["status"],
        "resources": resources,
    }
    action = value.get("action")
    if (
        isinstance(action, dict)
        and action.get("resource") in _RESOURCES
        and isinstance(action.get("outcome"), str)
        and action["outcome"] in _OUTCOMES
    ):
        result["action"] = {
            "resource": action["resource"],
            "outcome": action["outcome"],
        }
    return result


def _read_pressure(path, container, started_at, *, now=None, allow_stale=False):
    try:
        with _directory(path) as directory:
            raw, _ = workspace_preferences._read_file(
                directory, _PRESSURE, private=True, maximum=4096
            )
            if raw is None:
                return None
            private = workspace_preferences._decode(raw)
            result = _public(private, container, started_at)
            directory.check()
        if result is None:
            return None
        age = (time.time() if now is None else now) - result["observed_at"]
        if not allow_stale and not -1 <= age <= _FRESH:
            return None
        return private, result
    except (ValueError, OSError, TypeError, RecursionError, OverflowError):
        return None


def read_status(path, container, started_at, *, now=None, allow_stale=False):
    """Read one bounded display snapshot. Never return private owner evidence."""
    snapshot = _read_pressure(
        path, container, started_at, now=now, allow_stale=allow_stale
    )
    return snapshot[1] if snapshot is not None else None


def owner_stop_matches(path, container, started_at, observed_at, stop_token):
    """Match fresh, host-private evidence for the same owning generation."""
    snapshot = _read_pressure(path, container, started_at)
    if snapshot is None:
        return False
    private, public = snapshot
    return (
        public["observed_at"] >= observed_at
        and _OWNER_STOP_TOKEN in private
        and private[_OWNER_STOP_TOKEN] == stop_token
    )


def manual_intent_name(container, started_at):
    """Keep uncertainty tied to one run without retiring an older uncertain file."""
    digest = hashlib.sha256(f"{container}\n{started_at}".encode("ascii")).hexdigest()
    return f"pending-live-limits-{digest}.json"


def manual_update_pending(path, container, started_at):
    """Read under the shared budget gate; malformed or unsafe evidence refuses."""
    name = manual_intent_name(container, started_at)
    try:
        with _directory(path) as directory:
            raw, _ = workspace_preferences._read_file(
                directory, name, private=True, maximum=2048
            )
            directory.check()
        return raw is not None
    except (OSError, ValueError):
        return True


def _publish(path, value, *, durable=False):
    with (
        _directory(path) as directory,
        workspace_preferences._locked(directory, _PRESSURE_LOCK) as lock,
    ):
        _, info = workspace_preferences._read_file(
            directory, _PRESSURE, private=True, maximum=4096
        )
        workspace_preferences._write(
            directory,
            lock,
            value,
            info,
            name=_PRESSURE,
            lock_name=_PRESSURE_LOCK,
            durable=durable,
        )


def _choice(name, item, cap):
    limit = _number(item.get("limit"))
    if limit is None:
        return None, None
    usage = _number(item.get("used"))
    early_tasks = name == "tasks" and usage is not None and usage * 100 >= 85 * limit
    if item.get("constrained") is not True and not early_tasks:
        return None, None
    if limit >= cap:
        return None, "ceiling"
    room = _number(item.get("increase_room"))
    step = _STEPS[name]
    wanted = min(cap - limit, step)
    if name in ("memory", "swap"):
        page = os.sysconf("SC_PAGE_SIZE")
        wanted -= wanted % page
        if not wanted:
            return None, "ceiling"
    if room is None or room < wanted:
        return None, "reserve"
    return limit + wanted, None


def _private_shm(info):
    """Admit only Podman's own per-container shared-memory bind."""
    try:
        ident = info["Id"]
        spec_path = Path(info["OCIConfigPath"])
        if (
            not spec_path.is_absolute()
            or ".." in spec_path.parts
            or spec_path.parts[-4:]
            != ("overlay-containers", ident, "userdata", "config.json")
        ):
            return False
        spec = guarded_devices._read_bundle(spec_path)
        ipc = [item for item in spec["linux"]["namespaces"] if item["type"] == "ipc"]
        if len(ipc) != 1 or ipc[0].get("path") not in (None, ""):
            return False
        mounts = spec["mounts"]
        if not isinstance(mounts, list) or not 1 <= len(mounts) <= 128:
            return False
        shm = []
        for mount in mounts:
            target = Path(mount["destination"])
            if not target.is_absolute() or target == Path("/") or ".." in target.parts:
                return False
            if target == Path("/dev") and mount["type"] != "tmpfs":
                return False
            if target.is_relative_to("/dev/shm"):
                shm.append(mount)
        return (
            len(shm) == 1
            and shm[0]["destination"] == "/dev/shm"
            and shm[0]["type"] == "bind"
            and shm[0]["source"] == str(spec_path.parent / "shm")
        )
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return False


class Monitor:
    """Follow one verified running workspace across ordinary client turnover."""

    def __init__(
        self,
        box,
        path,
        data,
        info,
        env,
        run_lock,
        *,
        allow_updates,
        start_ticks=None,
        lifetime=None,
        stop_token=None,
    ):
        self.box, self.path, self.data = box, path, data.copy()
        self.container = info["Id"]
        state = info["State"]
        self.started_at, self.pid, self.cgroup = (
            state["StartedAt"],
            state["Pid"],
            state["CgroupPath"],
        )
        self.env = env
        self.run_lock = run_lock
        self.allow_updates = allow_updates
        self.start_ticks = start_ticks
        self.lifetime = lifetime
        self.stop_token = stop_token
        self.ending = threading.Event()
        self.active = threading.Event()
        self.owner = None
        self.guest = None
        self.guest_lock = threading.Lock()
        self.action = None
        self.previous = None
        self.last = {}
        self.uncertain = set()
        prior = read_status(path, self.container, self.started_at, allow_stale=True)
        if prior and prior.get("action", {}).get("outcome") == "unverified":
            self.action = prior["action"]
            self.uncertain.update(_RESOURCES)
        self.thread = threading.Thread(
            target=self._run, name="oc-box-pressure", daemon=True
        )

    def _guest_stream(self):
        source = (self.box.PACKAGE / "resource_monitor_guest.py").read_text()
        guest = subprocess.Popen(
            [
                "podman",
                "--remote=false",
                "exec",
                "-i",
                self.container,
                "/usr/bin/env",
                "-i",
                "PATH=/opt/oc-box/runtime/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "python3",
                "-I",
                "-S",
                "-B",
                "-c",
                source,
                secrets.token_hex(16),
            ],
            env=self.env,
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            bufsize=0,
        )
        self.guest = guest
        os.set_blocking(guest.stdin.fileno(), False)

    def _send(self, value):
        advisory = {
            **value,
            "resources": {
                name: {field: row[field] for field in _GUEST_FIELDS}
                for name, row in value["resources"].items()
            },
        }
        wire = (
            json.dumps(advisory, separators=(",", ":"), allow_nan=False) + "\n"
        ).encode()
        if len(wire) > 4096:
            return
        with self.guest_lock:
            guest = self.guest
            if guest is not None and not self.ending.is_set() and guest.poll() is None:
                try:
                    os.write(guest.stdin.fileno(), wire)
                except OSError as error:
                    if error.errno not in (errno.EAGAIN, errno.EPIPE, errno.EBADF):
                        raise

    def _sample(self):
        if __package__:
            from . import resource_sampler
        else:
            import resource_sampler
        sample = resource_sampler.sample(
            self.container, self.started_at, self.pid, self.cgroup, self.previous
        )
        if sample["state"]["identity"][:2] != [self.pid, self.start_ticks]:
            raise resource_sampler.SampleUnavailable()
        return sample

    def _publish_sample(self, value):
        private = value
        if self._may_apply() and (
            self.stop_token is not None
            # Legacy V1 owners have no stop token when control is absent.
            or self.owner is None
            and not os.path.lexists(self.path.with_name("control"))
        ):
            private = {**value, _OWNER_STOP_TOKEN: self.stop_token}
        _publish(self.path, private)

    def _apply(self, sample, caps):
        if not self._may_apply():
            return
        if __package__:
            from . import resource_limit_apply
        else:
            import resource_limit_apply
        now = time.monotonic()
        for name in _RESOURCES:
            if name not in caps or name in self.uncertain:
                continue
            item = sample["resources"].get(name, {})
            target, withheld = _choice(name, item, caps[name])
            if withheld is not None:
                self.action = {"resource": name, "outcome": withheld}
            if target is None or now - self.last.get(name, -_COOLDOWN) < _COOLDOWN:
                continue
            limit = item["limit"]
            kernel = (
                self.pid,
                self.start_ticks,
                self.cgroup,
                tuple(sample["state"]["identity"][2:]),
            )

            def authorize():
                if (
                    not self._may_apply()
                    or read_policy(self.path).get(name) != caps[name]
                ):
                    raise PolicyError("Resource update is no longer authorized.")

            def recheck():
                authorize()
                latest = self._sample()
                current = latest["resources"].get(name, {})
                if (
                    latest["state"]["identity"] != sample["state"]["identity"]
                    or current.get("limit") != limit
                    or _choice(name, current, caps[name])[0] != target
                ):
                    raise PolicyError("Resource pressure changed before update.")
                intent = _public(latest, self.container, self.started_at)
                if intent is None:
                    raise PolicyError("Resource snapshot could not be verified.")
                # If the launcher dies during dispatch, a successor on this
                # same container run must not treat a retry as safe.
                intent["action"] = {"resource": name, "outcome": "unverified"}
                _publish(self.path, intent, durable=True)

            with _budget(self.path) as admitted:
                if not admitted or manual_update_pending(
                    self.path, self.container, self.started_at
                ):
                    return
                self.last[name] = now
                try:
                    resource_limit_apply.live(
                        self.box,
                        self.data["id"],
                        self.container,
                        self.started_at,
                        {name: target},
                        expected={name: limit},
                        expected_cgroup=kernel,
                        admit=recheck,
                        dispatch=authorize,
                    )
                except (ValueError, OSError, subprocess.SubprocessError) as error:
                    outcome = "unavailable"
                    if getattr(error, "reason", None) == "unverified":
                        outcome = "unverified"
                        self.uncertain.update(_RESOURCES)
                else:
                    outcome = "applied"
                self.action = {"resource": name, "outcome": outcome}
            return

    def _may_apply(self):
        if not self.allow_updates or not self.active.is_set() or self.ending.is_set():
            return False
        if self.lifetime is None:
            return False
        try:
            with workspace_control._workspace_directory(self.path) as directory:
                workspace_control._same_file(
                    directory,
                    "lock",
                    self.lifetime.fileno(),
                    private=False,
                )
            if self.stop_token is not None and not workspace_control.unchanged(
                self.path, self.stop_token
            ):
                return False
        except (OSError, ValueError):
            return False
        if self.owner is None:
            return not str(self.data.get("opencode_version", "")).startswith("2.")
        return (
            self.owner.bound
            and not self.owner.closing
            and self.owner.child is not None
            and self.owner.child.poll() is None
        )

    def _run(self):
        try:
            self._loop()
        except Exception:
            # A broken optional probe must not print into the native terminal.
            # Its last sample naturally becomes unavailable to readers.
            pass
        finally:
            os.close(self.run_lock)

    def _loop(self):
        if __package__:
            from . import resource_sampler, status_report
        else:
            import resource_sampler
            import status_report

        try:
            cpu = float(self.data.get("cpus"))
            cpu = int(cpu * 1000) if 0 < cpu < 10**6 else None
        except (TypeError, ValueError, OverflowError):
            cpu = None
        try:
            memory = status_report.memory_limit(self.data.get("memory", ""))
        except (ValueError, OverflowError):
            memory = None
        saved = {
            "tasks": self.data.get("pids"),
            "cpu": cpu,
            "memory": memory,
            "swap": self.data.get("swap"),
        }
        early_until = time.monotonic() + 15
        while not self.ending.is_set():
            try:
                sample = self._sample()
            except (resource_sampler.SampleUnavailable, OSError, ValueError):
                self.previous = None
                self.ending.wait(1)
                continue
            try:
                caps = read_policy(self.path)
            except (OSError, ValueError):
                caps = {}
            try:
                self._apply(sample, caps)
            except (OSError, ValueError):
                pass
            self.previous = sample
            value = _public(sample, self.container, self.started_at)
            if value is not None and not self.ending.is_set():
                for name, row in value["resources"].items():
                    row["saved"] = _number(saved[name])
                    row["mode"] = "auto" if name in caps else "off"
                    row["ceiling"] = caps.get(name)
                if self.action is not None:
                    value["action"] = self.action
                try:
                    self._publish_sample(value)
                    self._send(value)
                except (OSError, ValueError):
                    pass
            fast = time.monotonic() < early_until or sample["status"] in (
                "warning",
                "critical",
            )
            interval = 0.25 if fast else 1
            self.ending.wait(interval)

    def close(self):
        self.active.clear()
        self.ending.set()
        if self.thread.ident is not None:
            self.thread.join(timeout=0.25)
        else:
            os.close(self.run_lock)
        self._close_guest()

    def _close_guest(self):
        with self.guest_lock:
            guest, self.guest = self.guest, None
        if guest is not None:
            try:
                guest.stdin.close()
                guest.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                try:
                    guest.kill()
                    guest.wait(timeout=0.5)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            except OSError:
                pass


@contextmanager
def _budget(path):
    """Serialize live limit updates for all workspaces in this host registry."""
    root = Path(path).parents[2]
    fd = workspace_preferences._open_directory(root)
    lock = None
    try:
        try:
            lock = workspace_control._open_file(fd, ".resource-budget.lock", write=True)
        except FileNotFoundError:
            try:
                lock = workspace_control._open_file(
                    fd, ".resource-budget.lock", write=True, create=True
                )
            except FileExistsError:
                lock = workspace_control._open_file(
                    fd, ".resource-budget.lock", write=True
                )
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
        else:
            workspace_control._same_file(fd, ".resource-budget.lock", lock)
            if os.fstat(lock).st_size:
                raise PolicyError("Unsafe resource budget lock.")
            yield True
    finally:
        if lock is not None:
            os.close(lock)
        os.close(fd)


def start(box, path, data, initial_info, *, stop_token=None):
    """Optional observation bound to the exact container this launcher started."""
    if not isinstance(initial_info, dict) or os.environ.get("OC_BOX_CONTAINER") == "1":
        return None
    expected_id = initial_info.get("Id")
    if not isinstance(expected_id, str) or not _ID.fullmatch(expected_id):
        return None
    if any(
        name.startswith(("CONTAINER_", "CONTAINERS_", "PODMAN_", "STORAGE_"))
        or name in ("DOCKER_HOST", "DOCKER_CONTEXT")
        for name in os.environ
    ):
        return None
    guard = box.runtime_safeguard.current()
    lifetime = box.workspace_service.LIFECYCLE_LOCK.get()
    v2 = str(data.get("opencode_version", "")).startswith("2.")
    env = (
        guard.engine_env.copy()
        if guard and guard.engine_env
        else box.maintenance_host_env()
    )
    try:
        info = box.inspect_owned(
            data, env=env, local_only=True, private=True, timeout=2
        )
        if not info or expected_id != info.get("Id"):
            return None
        state = info["State"]
        if (
            not _ID.fullmatch(info["Id"])
            or state.get("Running") is not True
            or state.get("Paused") is not False
            or type(state.get("Pid")) is not int
            or state["Pid"] <= 1
            or not isinstance(state.get("CgroupPath"), str)
            or not isinstance(state.get("StartedAt"), str)
        ):
            return None
        ticks = history_overlap_domains.observe_process_start(state["Pid"])
        run_lock, _ = workspace_control._acquire_workspace_gate(path, _RUN_LOCK, 0.1)
        try:
            monitor = Monitor(
                box,
                path,
                data,
                info,
                env,
                run_lock,
                allow_updates=(
                    guard is None
                    and not data.get("restore_incomplete")
                    and lifetime is not None
                    and lifetime[0] == path
                    and (not v2 or stop_token is not None)
                ),
                start_ticks=ticks,
                lifetime=lifetime[1] if lifetime is not None else None,
                stop_token=stop_token,
            )
        except BaseException:
            os.close(run_lock)
            raise
        if v2 and _private_shm(info):
            try:
                with guard.spawn(box) if guard else nullcontext():
                    monitor._guest_stream()
            except (box.BoxError, OSError, ValueError, subprocess.SubprocessError):
                monitor._close_guest()
        try:
            monitor.thread.start()
        except RuntimeError:
            monitor.close()
            raise
        try:
            if __package__:
                from . import resource_observer
            else:
                import resource_observer
            resource_observer.ensure(box, path)
        except (ImportError, OSError, ValueError, subprocess.SubprocessError):
            pass
        return monitor
    except (box.BoxError, OSError, ValueError, TypeError, KeyError, RuntimeError):
        return None

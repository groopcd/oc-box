"""Classify reset requests and persist separately verified stopped limits."""

from dataclasses import dataclass, field
from decimal import Decimal
import json
import os
import re

if __package__:
    from . import workspace_preferences
else:
    import workspace_preferences


_PENDING_FILE = "pending-resource-limits.json"
PENDING_MESSAGE = (
    "A stopped resource update is pending verification or registry publication. "
    "Use the same 'oc-box reset' fixed-limit options with the original stopped "
    "container to verify the result; this does not dispatch the update again."
)
_LIMIT_NAMES = ("pids", "cpus", "memory", "swap")
_ENGINE_LIMITS = {"pids": "tasks", "cpus": "cpu", "memory": "memory", "swap": "swap"}
_WITNESS = re.compile(r"[0-9a-f]{64}")
_MAX_SIZE = 1024**5
_AUTO_OPTIONS = {
    "auto_pids_max": "pids",
    "auto_cpus_max": "cpus",
    "auto_memory_max": "memory",
    "auto_swap_max": "swap",
}
_PREFERENCE_NAMES = ("host_drop", "host_clipboard", "host_clipboard_symlinks")
_NATIVE_SWITCHES = ("new", "resume", "no_vault")
_NATIVE_VALUES = (
    "model",
    "host_file_open",
    "image_preview",
    "live_history_sync",
    "live_history_sync_sidebar",
    "features_sidebar",
)
_CREATION_OPTIONS = (
    "distro",
    "device",
    "podman_arg",
    "clear_devices",
    "clear_podman_args",
)


class PendingUpdateError(ValueError):
    """A dashboard update has unresolved stopped-resource intent."""

    def __init__(self):
        super().__init__(PENDING_MESSAGE)


def legacy(args):
    return not (
        args.reset_recreate
        or getattr(args, "opencode_version", None) is not None
        or getattr(args, "verify_runtime", None) is not None
        or any(getattr(args, name) for name in (*_NATIVE_SWITCHES, *_CREATION_OPTIONS))
        or any(
            getattr(args, name) is not None
            for name in (
                "cpus",
                "memory",
                "pids_limit",
                "swap",
                *_AUTO_OPTIONS,
                *_PREFERENCE_NAMES,
                *_NATIVE_VALUES,
            )
        )
    )


def memory_bytes(value):
    """Parse a Podman-style number of bytes, with optional binary size suffix."""
    match = re.fullmatch(
        r"([0-9]{1,16}(?:\.[0-9]{1,8})?)([kmgtp]?)(?:i?b)?",
        str(value),
        re.IGNORECASE | re.ASCII,
    )
    if match is None:
        return None
    amount = Decimal(match[1]) * 1024 ** " kmgtp".index(match[2].lower() or " ")
    if amount == amount.to_integral_value() and amount <= _MAX_SIZE:
        return int(amount)
    return None


def _millicores(value):
    if not re.fullmatch(r"[0-9]{1,4}(?:\.[0-9]{1,3})?", str(value), re.ASCII):
        return None
    units = int(Decimal(value) * 1000)
    return units if 0 <= units <= 1024_000 else None


def cpu_create_args(value):
    units = _millicores(value)
    if units and units < 10:
        # A CFS quota must be at least one millisecond. The default 100 ms
        # period cannot express 1–9 millicores, but the 1 s period can.
        return ("--cpu-period=1000000", f"--cpu-quota={units * 1000}")
    return ("--cpus", value)


def _limit(box, name, value, flag, *, automatic=False):
    if name == "pids":
        if isinstance(value, int):
            number = value
        else:
            number = int(value) if re.fullmatch(r"[0-9]{1,10}", value) else 0
        minimum = 1 if automatic else 32
        if minimum <= number <= 2**31 - 1:
            return number
        raise box.BoxError(
            f"{flag} must be a whole task count from {minimum} to 2147483647."
        )
    if name == "cpus":
        units = _millicores(value)
        if units is not None and (units > 0 or not automatic):
            return units
        raise box.BoxError(
            f"{flag} must specify cores up to 1024, with up to three decimal places."
        )
    amount = memory_bytes(value)
    allow_zero = not automatic
    if amount is not None and (amount > 0 or allow_zero):
        return amount
    minimum = "nonnegative" if allow_zero else "positive"
    raise box.BoxError(
        f"{flag} must be a {minimum} whole-byte size up to 1 PiB (for example 2g)."
    )


def _podman_settings(box, args, data):
    devices, options = box.podman_settings(data, args)
    return {
        key: value
        for key, value in (
            ("distro", args.distro or data["distro"]),
            ("devices", devices),
            ("podman_args", options),
        )
        if value != data.get(key, [])
    }


@dataclass(frozen=True)
class Request:
    mode: str
    settings: dict = field(default_factory=dict)
    limits: dict = field(default_factory=dict)
    preferences: dict = field(default_factory=dict)
    policy: dict = field(default_factory=dict)


def request(box, args, data):
    limits = {}
    for name in _LIMIT_NAMES:
        option = "pids_limit" if name == "pids" else name
        value = getattr(args, option)
        if value is not None:
            limits[name] = _limit(box, name, value, "--" + option.replace("_", "-"))
    policy = {
        name: (
            None
            if value == "off"
            else _limit(
                box, name, value, "--" + option.replace("_", "-"), automatic=True
            )
        )
        for option, name in _AUTO_OPTIONS.items()
        if (value := getattr(args, option)) is not None
    }
    preferences = {
        name: value
        for name in _PREFERENCE_NAMES
        if (value := getattr(args, name)) is not None
    }
    if args.model is not None:
        try:
            box.opencode_compat.model(args.model)
        except ValueError as exc:
            raise box.BoxError(str(exc)) from None
    opencode_version = getattr(args, "opencode_version", None)
    if opencode_version is not None:
        if not box.is_standalone(data):
            raise box.BoxError(
                "--opencode-version applies only to standalone workspaces; ordinary workspaces always match the host OpenCode version."
            )
        opencode_version = box.validate_standalone_version(opencode_version)
    verify_runtime = getattr(args, "verify_runtime", None)
    if verify_runtime is not None:
        if not box.is_standalone(data):
            raise box.BoxError(
                "--verify-runtime/--no-verify-runtime apply only to standalone workspaces."
            )
        target_ver = opencode_version or data.get("opencode_version", "1.0.0")
        if verify_runtime is True and box.opencode_compat.major(target_ver) != 2:
            raise box.BoxError("--verify-runtime requires native OpenCode 2.x.")
    if (
        opencode_version is not None
        and box.opencode_compat.major(opencode_version) != 2
        and (
            verify_runtime is True
            or (verify_runtime is None and data.get("verify_runtime") is True)
        )
    ):
        raise box.BoxError(
            "Pass --no-verify-runtime before switching a standalone workspace to OpenCode 1.x."
        )
    native = any(getattr(args, name) for name in _NATIVE_SWITCHES) or any(
        getattr(args, name) is not None for name in _NATIVE_VALUES
    )
    structural = any(getattr(args, name) for name in _CREATION_OPTIONS)
    settings = _podman_settings(box, args, data) if structural else {}
    explicit = args.reset_recreate
    if policy and any(
        (
            explicit,
            structural,
            limits,
            preferences,
            native,
            opencode_version is not None,
            verify_runtime is not None,
        )
    ):
        raise box.BoxError(
            "Save automatic resource ceilings separately from other reset changes."
        )
    if (
        (opencode_version is not None or verify_runtime is not None)
        and not explicit
        and any((structural, limits, preferences, native))
    ):
        raise box.BoxError(
            "Change standalone --opencode-version/--verify-runtime separately from other reset options, or pass --recreate."
        )
    if settings and not explicit:
        mode = "recreate-required"
    elif explicit or legacy(args):
        mode = "recreate"
        if opencode_version is not None and opencode_version != data.get(
            "opencode_version"
        ):
            settings = {**settings, "opencode_version": opencode_version}
        if verify_runtime is not None and verify_runtime != bool(
            data.get("verify_runtime") is True
        ):
            settings = {**settings, "verify_runtime": verify_runtime}
    elif opencode_version is not None or verify_runtime is not None:
        standalone_updates = {}
        if opencode_version is not None and opencode_version != data.get(
            "opencode_version"
        ):
            standalone_updates["opencode_version"] = opencode_version
        if verify_runtime is not None and verify_runtime != bool(
            data.get("verify_runtime") is True
        ):
            standalone_updates["verify_runtime"] = verify_runtime
        if not standalone_updates:
            mode = "unchanged"
        else:
            mode = "opencode-version"
            settings = standalone_updates
    elif limits and (native or preferences):
        raise box.BoxError(
            "Apply fixed resource limits separately from client or preference options."
        )
    elif native:
        mode = "client"
    elif limits:
        mode = "fixed"
    elif preferences:
        mode = "preferences"
    elif policy:
        mode = "policy"
    else:
        mode = "unchanged"
    if mode in ("recreate", "recreate-required"):
        proposed = {**data, **settings, **_saved_values(limits)}
        legacy_cpu = cpu_create_args(proposed.get("cpus"))[0] == "--cpus"
        for option in proposed.get("podman_args", []):
            box.validate_podman_arg(
                option,
                legacy_swap="swap" not in proposed,
                legacy_cpu=legacy_cpu,
            )
        for device in proposed.get("devices", []):
            box.validate_device(device)
        if "swap" in proposed:
            swap_total(box, proposed)
    return Request(mode, settings, limits, preferences, policy)


def _saved_values(limits):
    result = dict(limits)
    if "cpus" in result:
        whole, fraction = divmod(result["cpus"], 1000)
        result["cpus"] = f"{whole}.{fraction:03d}".rstrip("0").rstrip(".")
    if "memory" in result:
        result["memory"] = str(result["memory"])
    return result


def settings_for_recreation(data, request, distros):
    # Reset rebuilds the catalog OS, including for a full restore. Keep
    # restored internal paths for the preserved home and native history.
    desired = {**data, **request.settings, **_saved_values(request.limits)}
    if desired.get("standalone") is True:
        if desired.get("verify_runtime") is False:
            desired.pop("verify_runtime", None)
        desired.pop("runtime_digest", None)
    desired.update(image=distros[desired["distro"]][0], ready=False)
    return desired


def swap_total(box, data):
    memory = memory_bytes(data.get("memory"))
    swap = data.get("swap")
    if not memory or type(swap) is not int or not 0 <= swap <= _MAX_SIZE:
        raise box.BoxError(
            "An explicit swap limit requires a valid positive RAM limit."
        )
    return memory + swap


def save_preferences(box, path, data, request):
    if not request.preferences:
        return
    try:
        workspace_preferences.set_preferences(path, data["id"], **request.preferences)
    except workspace_preferences.PreferenceError as exc:
        raise box.BoxError(str(exc)) from None
    print("Saved workspace preferences for future clients.")


def save_policy(box, path, request):
    if __package__:
        from . import resource_monitor
    else:
        import resource_monitor
    try:
        resource_monitor.save_policy(
            path,
            {_ENGINE_LIMITS[name]: value for name, value in request.policy.items()},
        )
    except (OSError, ValueError) as exc:
        raise box.BoxError(str(exc)) from None
    print("Saved workspace automatic resource ceilings.")


def _validate_witness(box, witness):
    if (
        type(witness) is not dict
        or witness.keys() != {"container", "binding", "post"}
        or any(
            type(value) is not str or not _WITNESS.fullmatch(value)
            for value in witness.values()
        )
    ):
        raise box.BoxError("The exact stopped resource binding could not be verified.")


def pending(box, path, data):
    """Read the fixed-limit recovery intent without creating anything."""
    try:
        path.with_name(_PENDING_FILE).lstat()
    except FileNotFoundError:
        return None
    try:
        with workspace_preferences._directory(path, data["id"]) as directory:
            raw, _ = workspace_preferences._read_file(
                directory, _PENDING_FILE, private=True, maximum=2048
            )
            if raw is None:
                return None
            record = workspace_preferences._decode(raw)
            if (
                type(record) is not dict
                or record.keys() != {"version", "workspace", "witness", "limits"}
                or type(record["version"]) is not int
                or record["version"] != 1
                or record["workspace"] != data["id"]
                or type(record["limits"]) is not dict
                or not record["limits"]
                or record["limits"].keys() - set(_LIMIT_NAMES)
                or any(type(value) is not int for value in record["limits"].values())
            ):
                raise ValueError
            _validate_witness(box, record["witness"])
            return record
    except (OSError, ValueError, box.BoxError):
        raise box.BoxError(
            "The stopped resource update intent is invalid or unavailable. No substitute resource was admitted."
        ) from None


def saved_limits(data):
    return {
        "pids": data.get("pids"),
        "cpus": _millicores(data.get("cpus")),
        "memory": memory_bytes(data.get("memory")),
        "swap": data.get("swap"),
    }


def apply_fixed(box, path, data, request, intent, *, reviewed=None):
    """Apply and publish fixed limits; interactive callers get quiet fixed errors."""
    if reviewed is None:
        return _apply_fixed(box, path, data, request, intent, None, None)
    if intent is not None:
        raise PendingUpdateError()
    with workspace_preferences._OwnedIntent(
        box, path, data["id"], _PENDING_FILE
    ) as owned:
        return _apply_fixed(box, path, data, request, None, reviewed, owned)


def _apply_fixed(box, path, data, request, intent, reviewed, owned):
    if __package__:
        from . import resource_limit_apply
    else:
        import resource_limit_apply

    desired = request.limits
    changes = {_ENGINE_LIMITS[name]: value for name, value in desired.items()}
    pending_path = path.with_name(_PENDING_FILE)
    expected = None if intent is None else intent["witness"]
    prepared = False

    def prepare(witness):
        nonlocal prepared
        _validate_witness(box, witness)
        prepared = True
        if intent is None:
            value = {
                "version": 1,
                "workspace": data["id"],
                "witness": witness,
                "limits": desired,
            }
            # Keep workspace.json untouched until the actuator verifies the
            # exact resource and its limits after the native operation.
            if owned is not None:
                owned.publish(value)
            else:
                with box._atomic_json_file(
                    pending_path, durable=True, replace=False
                ) as stream:
                    json.dump(value, stream)
        elif witness != expected:
            raise box.BoxError(PENDING_MESSAGE)

    def keep_or_clear():
        if reviewed.dispatch.started:
            raise PendingUpdateError()
        if prepared:
            try:
                reviewed.verify_registration(box)
                owned.remove(data, never_dispatched=True)
            except (OSError, ValueError, box.BoxError):
                raise PendingUpdateError() from None

    try:
        binding = {} if reviewed is None else {"reviewed": reviewed}
        verified = resource_limit_apply.offline(
            box, path, data, changes, expected=expected, prepare=prepare, **binding
        )
    except resource_limit_apply.LimitError as exc:
        if reviewed is not None:
            keep_or_clear()
            raise
        reason = getattr(exc, "reason", None)
        explanation = {
            "busy": "The workspace is busy; exit clients and retry on the stopped container.",
            "stale": "The original stopped container, private home or saved evidence could not be reverified.",
            "unverified": "The engine change could not be verified and limits may have changed.",
            "podman-limits": "Podman did not provide the required exact CPU, RAM, swap and task limits.",
            "engine-selectors": "A Podman or Docker engine environment override is present; no substitute engine was used.",
        }.get(
            reason,
            "A verified stopped-container update is unsupported on this configuration.",
        )
        suffix = " " + PENDING_MESSAGE if prepared or intent is not None else ""
        raise box.BoxError(explanation + suffix) from None
    except OSError:
        if reviewed is not None:
            keep_or_clear()
            raise resource_limit_apply.LimitError("unsupported") from None
        raise box.BoxError(
            "Stopped resource update could not be completed. " + PENDING_MESSAGE
        ) from None
    except KeyboardInterrupt:
        if reviewed is not None:
            keep_or_clear()
        raise
    if type(verified) is not dict or any(
        type(verified.get(name)) is not int or verified[name] != amount
        for name, amount in changes.items()
    ):
        if reviewed is not None:
            raise PendingUpdateError()
        raise box.BoxError(
            "Stopped resource limits could not be verified. " + PENDING_MESSAGE
        )
    if reviewed is not None and (
        not (reviewed.dispatch.started or reviewed.dispatch.verified_noop)
        or owned.published is None
    ):
        raise PendingUpdateError()

    # A value already set in both Podman and the registry is a true no-op:
    # preserve the saved spelling, and make no registry write.
    saved = saved_limits(data)
    updates = {name: value for name, value in desired.items() if saved[name] != value}
    try:
        updated = data
        if reviewed is not None:
            reviewed.verify_registration(box)
            reviewed.verify_stop()
        if updates:
            updated = {**data, **_saved_values(updates)}
            if reviewed is None:
                box.atomic_json(path, updated, durable=True)
            else:
                box.atomic_json(
                    path,
                    updated,
                    durable=True,
                    publish_gate=lambda: reviewed.publication_gate(box),
                )
            if box.read_json(path) != updated:
                raise box.BoxError("The registry readback did not match.")
        if prepared or intent is not None:
            if reviewed is not None:
                reviewed.verify_stop()
                owned.remove(updated)
            else:
                with workspace_preferences._directory(path, data["id"]) as directory:
                    os.unlink(_PENDING_FILE, dir_fd=directory.fd)
                    os.fsync(directory.fd)
    except (OSError, ValueError, box.BoxError):
        if reviewed is not None:
            raise PendingUpdateError() from None
        raise box.BoxError(
            "Stopped limits were verified, but registry publication or cleanup was not confirmed. "
            + PENDING_MESSAGE
        ) from None

    if reviewed is not None:
        return 0
    if updates or prepared or intent is not None:
        print(
            "Verified stopped container limits and saved the requested workspace settings."
        )
    else:
        print(
            "Requested limits already match the stopped container and saved workspace settings."
        )
    return 0


def apply_opencode_version(box, path, data, request):
    if not box.is_standalone(data):
        raise box.BoxError(
            "--opencode-version/--verify-runtime apply only to standalone workspaces."
        )
    target = request.settings.get("opencode_version")
    verify_runtime = request.settings.get("verify_runtime")
    if target is None and verify_runtime is None:
        raise box.BoxError("Missing target standalone runtime change.")
    if target is not None:
        if not isinstance(target, str):
            raise box.BoxError("Missing target OpenCode version.")
        target = box.validate_standalone_version(target)
    if verify_runtime is not None and type(verify_runtime) is not bool:
        raise box.BoxError("Invalid standalone runtime verification value.")
    info = box.inspect_owned(data)
    if info is not None:
        state = info.get("State") if isinstance(info, dict) else None
        status = state.get("Status") if isinstance(state, dict) else None
        if (
            not isinstance(state, dict)
            or state.get("Running") is not False
            or state.get("Paused") is True
            or status not in ("created", "configured", "exited", "stopped")
        ):
            raise box.BoxError(
                "The workspace container must be stopped before changing standalone runtime settings. "
                f"Exit its launcher or run 'oc-box stop --workspace {data['id']}' first."
            )
    updated = dict(data)
    if target is not None:
        updated["opencode_version"] = target
        updated.pop("runtime_digest", None)
    if verify_runtime is True:
        if box.opencode_compat.major(updated.get("opencode_version", "1.0.0")) != 2:
            raise box.BoxError("--verify-runtime requires native OpenCode 2.x.")
        updated["verify_runtime"] = True
        updated.pop("runtime_digest", None)
    elif verify_runtime is False:
        updated.pop("verify_runtime", None)
        updated.pop("runtime_digest", None)
    elif (
        updated.get("verify_runtime") is True
        and box.opencode_compat.major(updated.get("opencode_version", "1.0.0")) != 2
    ):
        raise box.BoxError(
            "Pass --no-verify-runtime before switching a standalone workspace to OpenCode 1.x."
        )
    box.atomic_json(path, updated, durable=True)
    parts = []
    if target is not None:
        parts.append(f"OpenCode version={target}")
    if verify_runtime is not None:
        parts.append(
            "runtime artifact verification="
            + ("enabled" if verify_runtime else "disabled")
        )
    print(
        "Updated standalone workspace settings ("
        + ", ".join(parts)
        + "). The next launch will apply and verify them inside the container."
    )
    return 0


def preview(request, intent):
    messages = {
        "recreate-required": "Change container creation settings; --recreate is required to rebuild and launch.",
        "recreate": "Rebuild the container OS and launch, retaining the project, private home and sessions.",
        "client": "Start or attach a native client using the existing container.",
        "fixed": "Check the stopped container and apply only verified in-place resource changes.",
        "opencode-version": "Check that the standalone container is stopped and save the updated standalone runtime settings without rebuilding the OS.",
        "preferences": "Save host preferences for future clients.",
        "policy": "Save host-only ceilings for future automatic resource increases.",
        "unchanged": "Requested creation settings already match the registration; no rebuild.",
    }
    print("Reset plan: " + messages[request.mode])
    if request.settings:
        print("Creation settings: " + ", ".join(request.settings))
    if request.limits:
        print(
            "Fixed limits: "
            + ", ".join(f"{name}={value}" for name, value in request.limits.items())
            + " (tasks, millicores or bytes)"
        )
    if request.preferences:
        print(
            "Host preferences: "
            + ", ".join(
                f"{name}={'on' if value else 'off'}"
                for name, value in request.preferences.items()
            )
        )
    if request.policy:
        print(
            "Automatic ceilings: "
            + ", ".join(
                f"{name}={'off' if value is None else value}"
                for name, value in request.policy.items()
            )
            + " (tasks, millicores or bytes)"
        )
    if intent is not None:
        print(
            "An unfinished fixed-limit update must be reconciled with the original stopped container."
        )
    print("Container state and engine support were not probed.")
    return 0

"""Apply reviewed dashboard resource changes on the host."""

from contextlib import contextmanager
from dataclasses import dataclass, replace
import fcntl
import os
import time

if __package__:
    from . import (
        entrypoint_migration,
        opencode_compat,
        resource_fix,
        resource_limit_apply as actuator,
        resource_monitor as monitor,
        resource_sampler as sampler,
        runtime_safeguard,
        status_report,
        tui_limit_apply,
        tui_limits,
        workspace_control as control,
        workspace_preferences,
        workspace_reset,
        workspace_service,
    )
else:
    import entrypoint_migration
    import opencode_compat
    import resource_fix
    import resource_limit_apply as actuator
    import resource_monitor as monitor
    import resource_sampler as sampler
    import runtime_safeguard
    import status_report
    import tui_limit_apply
    import tui_limits
    import workspace_control as control
    import workspace_preferences
    import workspace_reset
    import workspace_service


FixError = resource_fix.FixError
_CPU_SAMPLE_INTERVAL = sampler._MIN_INTERVAL_NS / 10**9 + 0.025
_RESET_LIMIT = {value: key for key, value in workspace_reset._ENGINE_LIMITS.items()}
LIVE_PENDING_MESSAGE = (
    "A live resource update may have changed limits. Check Status and stop the "
    "workspace normally before requesting another adjustment on a new run."
)


class PendingFixError(FixError):
    """Fixed guidance for a retained dispatch fence."""

    def __init__(self, message):
        super().__init__("unverified")
        self.args = (message,)


def _pending_stopped_error(workspace_id, intent):
    detail = workspace_reset.PENDING_MESSAGE
    if intent is not None:
        command = resource_fix.fixed_command(
            workspace_id,
            {
                workspace_reset._ENGINE_LIMITS[name]: value
                for name, value in intent["limits"].items()
            },
        )
        if command is not None:
            detail += "\nVerify it with: " + command
    return PendingFixError(detail)


def observe_stop_epoch(path, data):
    """Read the issuance epoch without creating or changing any control files."""
    try:
        return path, actuator.stop_observation(path, data)
    except (OSError, ValueError):
        return None


class StoppedRefusal(FixError):
    """This stopped review is known not to have dispatched an update."""


def _read_pressure(path, review):
    return monitor.read_status(
        path, review.container_id, review.started_at, allow_stale=True
    )


def _live(box, path, target, review, proposal):
    sampled_at = None
    data = target.record.data

    def require_owner():
        # A recovery Reader or quiet sync can use a running generation without
        # an ordinary V2 controller. This liveness check takes no service lease.
        if opencode_compat.major(
            data.get("opencode_version", "1.0.0")
        ) == 2 and not workspace_service.controller_running(
            box, data, create_runtime=False
        ):
            raise actuator.LimitError("busy")

    def admit_cgroup(identity, owned):
        nonlocal sampled_at
        pid, start, cgroup, witness = identity
        args = (review.container_id, review.started_at, pid, cgroup)
        observation = sampler.sample(*args)
        sampled_identity = observation["state"]["identity"]
        if sampled_identity != [pid, start, *witness]:
            raise actuator.LimitError("stale")
        if proposal.resource == "cpu":
            # Rate-based ancestor and host spare CPU need two samples. This is
            # an explicit decision; sustained automatic throttling is not required.
            time.sleep(_CPU_SAMPLE_INTERVAL)
            observation = sampler.sample(*args, previous=observation)
            if observation["state"]["identity"] != sampled_identity:
                raise actuator.LimitError("stale")
        row = observation["resources"][proposal.resource]
        if row.get("limit_kind") != "finite" or row.get("limit") != proposal.current:
            raise actuator.LimitError("stale")
        room = row.get("increase_room")
        if type(room) is not int or room < proposal.target - proposal.current:
            raise actuator.ReserveError()
        sampled_at = observation["state"]["monotonic_ns"]
        owned.publish(
            {
                "version": 1,
                "workspace": review.workspace_id,
                "container": review.container_id,
                "started_at": review.started_at,
            }
        )

    def dispatch():
        require_owner()
        if sampled_at is None or not (
            0 <= time.monotonic_ns() - sampled_at <= monitor._FRESH * 10**9
        ):
            raise actuator.ReserveError()

    def clear(owned, *, never_dispatched=False):
        try:
            target.verify_registration(box)
            owned.remove(data, never_dispatched=never_dispatched)
        except (OSError, ValueError, box.BoxError):
            raise PendingFixError(LIVE_PENDING_MESSAGE) from None

    require_owner()
    with monitor._budget(path) as admitted:
        if not admitted:
            raise FixError("busy")
        pending = workspace_reset.pending(box, path, data)
        if pending is not None:
            raise _pending_stopped_error(review.workspace_id, pending)
        if monitor.manual_update_pending(path, review.container_id, review.started_at):
            raise PendingFixError(LIVE_PENDING_MESSAGE)
        pressure = _read_pressure(path, review)
        if pressure is None or pressure["observed_at"] < review.observed_at:
            raise FixError("stale")
        if pressure.get("action", {}).get("outcome") == "unverified":
            raise PendingFixError(LIVE_PENDING_MESSAGE)
        changes = {proposal.resource: proposal.target}
        name = monitor.manual_intent_name(review.container_id, review.started_at)
        with workspace_preferences._OwnedIntent(
            box, path, review.workspace_id, name
        ) as owned:
            try:
                verified = actuator.live(
                    box,
                    review.workspace_id,
                    review.container_id,
                    review.started_at,
                    changes,
                    reviewed=target,
                    admit_cgroup=lambda identity: admit_cgroup(identity, owned),
                    dispatch=dispatch,
                )
            except (actuator.LimitError, KeyboardInterrupt):
                if target.dispatch.started:
                    raise PendingFixError(LIVE_PENDING_MESSAGE) from None
                if owned.directory is not None:
                    clear(owned, never_dispatched=True)
                raise
            if (
                not target.dispatch.started
                or type(verified) is not dict
                or verified != changes
            ):
                raise PendingFixError(LIVE_PENDING_MESSAGE)
            clear(owned)


@contextmanager
def _lifetime(path):
    # Use the same inode and nonblocking flock as the CLI lifetime lock. Open it
    # via the pinned registration directory so a substituted symlink is refused.
    with control._workspace_directory(path) as directory:
        try:
            fd = control._open_file(
                    directory, "lock", write=True, private=False, tighten=True
                )
        except FileNotFoundError:
            try:
                fd = control._open_file(directory, "lock", write=True, create=True)
            except FileExistsError:
                fd = control._open_file(
                    directory, "lock", write=True, private=False, tighten=True
                )
        with os.fdopen(fd, "r+") as stream:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise FixError("busy") from None
            control._same_file(directory, "lock", fd, private=False)
            held = workspace_service.LIFECYCLE_LOCK.set((path, stream))
            try:
                yield
            finally:
                workspace_service.LIFECYCLE_LOCK.reset(held)


@dataclass(frozen=True)
class SavedLimitsReview:
    target: actuator.ReviewedTarget
    limits: tuple[tuple[str, int], ...]


@contextmanager
def _saved_stopped(box, target):
    path, data = target.record.row.record_path, target.record.data
    with _lifetime(path):
        target.verify_registration(box)
        target.verify_stop()
        pending = workspace_reset.pending(box, path, data)
        if pending is not None:
            raise _saved_pending(data["id"], pending)
        yield path, data


def _saved_pending(workspace, intent):
    changes = {
        workspace_reset._ENGINE_LIMITS[name]: value
        for name, value in intent["limits"].items()
    }
    command = resource_fix.fixed_command(workspace, changes)
    message = (
        "A stopped limit change is pending. Inspect the current limits and "
        "confirm the pending change before reissuing the same fixed-limit command."
    )
    if command is not None:
        message += "\nRecorded request: " + command
    return tui_limits.SavedLimitError(message)


def _saved_target(box, selection):
    record = tui_limit_apply._workspace_record(box, selection.workspace_id)
    if record.row.project != selection.project or not selection.matches_configured(
        status_report.configured_limits(record.data)
    ):
        raise actuator.LimitError("stale")
    stop_token = actuator.stop_observation(record.row.record_path, record.data)
    return actuator.ReviewedTarget(
        record,
        selection.container_id,
        selection.state,
        selection.started_at,
        None,
        None,
        stop_token,
    )


def _saved_refusal(error):
    return tui_limits.SavedLimitError(
        {
            "stale": "The workspace or its limits changed. Refresh Status and review the limits again.",
            "busy": "The workspace is busy. Wait for the host operation to finish.",
        }.get(
            getattr(error, "reason", None),
            "A verified in-place limit change is unavailable for this workspace.",
        )
    )


def _saved_host(read_only, demo):
    if (
        read_only is not False
        or demo is not False
        or os.environ.get("OC_BOX_CONTAINER") == "1"
    ):
        raise tui_limits.SavedLimitError("This view cannot change workspace limits.")


def _check_saved_creation(box, data, limits):
    merged = {**data, **workspace_reset._saved_values(limits)}
    if "swap" in merged and limits.keys() & {"memory", "swap"}:
        try:
            workspace_reset.swap_total(box, merged)
        except box.BoxError:
            raise tui_limits.SavedLimitError(
                "Explicit swap requires a positive saved RAM limit."
            ) from None
    options = merged.get("podman_args", [])
    if limits.keys() & {"cpus", "swap"}:
        legacy_cpu = workspace_reset.cpu_create_args(merged["cpus"])[0] == "--cpus"
        for option in options:
            box.validate_podman_arg(
                option, legacy_swap="swap" not in merged, legacy_cpu=legacy_cpu
            )
    if "memory" in limits and "swap" not in merged:
        for option in reversed(options):
            name, _, value = option.partition("=")
            if name != "--memory-swap":
                continue
            combined = workspace_reset.memory_bytes(value)
            if value != "-1" and (combined is None or 0 < combined < limits["memory"]):
                raise tui_limits.SavedLimitError(
                    "RAM would exceed the saved custom Podman RAM-plus-swap limit on recreation."
                )
            break


def prepare_saved(box, selection, limits, *, read_only, demo):
    """Bind a requested settings edit to the exact stopped Podman snapshot."""
    _saved_host(read_only, demo)
    try:
        target = _saved_target(box, selection)
        changes = {
            workspace_reset._ENGINE_LIMITS[name]: value
            for name, value in limits.items()
        }
        with _saved_stopped(box, target) as (path, data):
            _check_saved_creation(box, data, limits)
            witness = actuator.offline(
                box, path, data, changes, reviewed=target, preview=True
            )
        return SavedLimitsReview(
            replace(target, stopped_witness=witness), tuple(limits.items())
        )
    except tui_limits.SavedLimitError:
        raise
    except Exception as error:
        raise _saved_refusal(error) from None


def apply_saved(box, review, *, read_only, demo):
    """Use the fixed-reset transaction, including its durable recovery intent."""
    _saved_host(read_only, demo)
    target = review.target
    if target.dispatch.started or target.dispatch.verified_noop:
        raise tui_limits.SavedLimitError(
            "This review was already used. Review the limits again."
        )
    request = workspace_reset.Request("fixed", limits=dict(review.limits))
    try:
        with _saved_stopped(box, target) as (path, data):
            result = workspace_reset.apply_fixed(
                box, path, data, request, None, reviewed=target
            )
            if type(result) is not int or result != 0:
                raise workspace_reset.PendingUpdateError()
    except tui_limits.SavedLimitError:
        raise
    except Exception as error:
        if isinstance(error, workspace_reset.PendingUpdateError) or (
            target.dispatch.started or target.dispatch.verified_noop
        ):
            path, data = target.record.row.record_path, target.record.data
            try:
                pending = workspace_reset.pending(box, path, data)
            except (OSError, ValueError, box.BoxError):
                pending = None
            if (
                pending is not None
                and pending["witness"]["container"] == target.container
                and pending["limits"] == request.limits
            ):
                raise _saved_pending(data["id"], pending) from None
            raise tui_limits.SavedLimitError(
                "Saving limits could not be verified. Check the stopped container "
                "and saved settings before making another change."
            ) from None
        raise _saved_refusal(error) from None


def _permanent(box, path, target, review, proposal):
    data = target.record.data
    name = _RESET_LIMIT[proposal.resource]
    saved = workspace_reset.saved_limits(data)[name]
    if not (name == "swap" and name not in data):
        minimum = 0 if name == "swap" else 1
        if type(saved) is not int or not minimum <= saved < proposal.target:
            raise FixError("stale")
    with _lifetime(path):
        pending = workspace_reset.pending(box, path, data)
        if pending is not None:
            raise _pending_stopped_error(review.workspace_id, pending)
        pressure = _read_pressure(path, review)
        if pressure is None or pressure["observed_at"] != review.observed_at:
            raise FixError("stale")
        request = workspace_reset.Request("fixed", limits={name: proposal.target})
        result = workspace_reset.apply_fixed(
            box, path, data, request, None, reviewed=target
        )
        if type(result) is not int or result != 0:
            raise FixError("unverified")


def apply(box, review, proposal, *, epoch):
    """Revalidate an issued action and report only a verified single effect."""
    if os.environ.get("OC_BOX_CONTAINER") == "1":
        raise FixError("unavailable")
    target = None

    def refusal(reason):
        if target is not None and target.dispatch.started:
            return FixError("unverified")
        if proposal.kind == "permanent" and reason != "unverified":
            return StoppedRefusal(reason)
        return FixError(reason)

    try:
        record = tui_limit_apply._workspace_record(box, review.workspace_id)
        if record.row.project != review.project:
            raise FixError("stale")
        path, data = record.row.record_path, record.data
        epoch_path, stop_token = epoch
        if epoch_path != path:
            raise FixError("stale")
        if (
            entrypoint_migration.durable_registry(data)
            or runtime_safeguard.current() is not None
            or runtime_safeguard.load(box, path) is not None
        ):
            raise FixError("unavailable")
        target = actuator.ReviewedTarget(
            record,
            review.container_id,
            review.state,
            review.started_at,
            proposal.resource,
            proposal.current,
            stop_token,
        )
        target.verify_stop()
        if proposal.kind == "live":
            _live(box, path, target, review, proposal)
        else:
            _permanent(box, path, target, review, proposal)
    except FixError as exc:
        if proposal.kind == "permanent" and exc.reason != "unverified":
            raise refusal(exc.reason) from None
        raise
    except workspace_reset.PendingUpdateError:
        try:
            pending = workspace_reset.pending(box, path, data)
        except (OSError, ValueError, box.BoxError):
            pending = None
        raise _pending_stopped_error(review.workspace_id, pending) from None
    except actuator.ReserveError:
        raise FixError("reserve") from None
    except actuator.LimitError as exc:
        reason = exc.reason
        raise refusal(
            reason if reason in ("busy", "stale", "unverified") else "unavailable"
        ) from None
    except tui_limit_apply.tui_storage.StorageError:
        raise refusal("stale") from None
    except Exception:
        dispatched = target is not None and target.dispatch.started
        raise FixError("unverified" if dispatched else "unavailable") from None

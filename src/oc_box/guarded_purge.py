"""One-engine final history pass for guarded plain purge.

The CLI must not authorize disposal from a history reply alone. This helper
hands back a stopped plan, not permission to remove anything. The caller must
hold the pinned workspace lifecycle lock and keep the same Engine open.
"""

import contextlib
from dataclasses import replace
import subprocess

if __package__:
    from . import (
        guarded_discard as disposal,
        history_reader,
        history_recovery,
        runtime_safeguard as runtime,
        workspace_control as control,
        workspace_identity,
        workspace_service,
    )
else:
    import guarded_discard as disposal
    import history_reader
    import history_recovery
    import runtime_safeguard as runtime
    import workspace_control as control
    import workspace_identity
    import workspace_service


_require = disposal._require


class _PassiveBox:
    """Only the fixed inspection, check and start calls used by Admission."""

    def __init__(self, box, engine, data, guard, path, token):
        self.box, self.engine, self.data, self.guard = box, engine, data, guard
        self.path, self.token = path, token
        self.BoxError = box.BoxError
        self.LABEL = box.LABEL
        self.ContainerCommand = box.ContainerCommand
        self.container_project = box.container_project
        self.validate_project = box.validate_project
        self.find_workspace = box.find_workspace
        self.before_start = None

    def _row(self):
        (row,) = self.engine.inspect("container", (self.guard.container,))
        expected = self.data
        _require(
            row["Id"] == self.guard.container
            and row["Name"] == expected["container"]
            and row["Config"]["Labels"].get(self.box.LABEL) == expected["id"]
            and row["Config"]["Labels"].get("io.oc-box.managed") == "true",
            "The guarded purge container identity changed.",
        )
        return row

    def inspect_owned(self, data, **options):
        _require(
            data["id"] == self.data["id"]
            and data["container"] in (self.data["container"], self.guard.container),
            "The guarded purge inspection target changed.",
        )
        return self._row()

    def podman(self, *args, **options):
        argv = args[1:] if args[:1] == ("--remote=false",) else args
        if argv == ("volume", "inspect", self.guard.volume):
            return self.engine.call("volume", "inspect", "--", self.guard.volume)
        if argv == ("start", self.guard.container):
            _require(
                self.before_start is not None, "No guarded purge start was admitted."
            )
            self.before_start()
            result = self.engine.call("start", "--", self.guard.container)
            _require(
                result.returncode == 0 and result.stdout == self.guard.container + "\n",
                "The guarded purge start was not confirmed.",
            )
            return result
        if argv == (
            "exec",
            "--workdir",
            "/",
            self.guard.container,
            *runtime.SYSTEM_HELPER,
            "-c",
            runtime.native_preflight.FINGERPRINT_SOURCE,
            runtime.PREFIX,
        ):
            return self.engine.call(*argv)
        raise disposal.Refused("Unsupported guarded purge engine operation.")

    def run(self, command, **options):
        argv = tuple(command)
        _require(
            argv
            == (
                "podman",
                "--remote=false",
                "exec",
                "--workdir",
                "/",
                "--user",
                "0:0",
                self.guard.container,
                "/bin/sh",
                "-c",
                runtime._PASSIVE_MOUNT_PROBE,
                "oc-box",
                self.container_project(self.data),
                self.data["home"],
            ),
            "Unsupported guarded purge mount probe.",
        )
        with control.disposal_admission(self.path) as observe:
            _require(
                observe() == (self.token, False),
                "Stop intent changed before the guarded mount probe.",
            )
            result = self.engine.call(*argv[2:])
            _require(
                result.returncode == 0,
                "The guarded purge mounts could not be accessed.",
            )
        return result

    def check_resource_controllers(self, data, **options):
        self.box.check_resource_controllers(data, bound_info=self.engine.read)


def _immutable(row, engine):
    return (
        row["Id"],
        row["Name"],
        row.get("Created"),
        row.get("Image"),
        tuple(row["Mounts"]),
        disposal._writable(engine.bound, row),
    )


def _generation(row):
    state = row["State"]
    return state["Pid"], state.get("ConmonPid"), state.get("StartedAt")


def _matches_stopped(row, plan):
    state = row["State"]
    return (
        runtime.entrypoint_migration._stopped(
            row, ("created", "configured", "exited", "stopped")
        )
        and (state["Status"], state.get("StartedAt"), state.get("FinishedAt"))
        == plan.container[1:4]
    )


class _History:
    def __init__(self, box, path, data, guard, engine, reviewed, admission):
        self.box, self.path, self.data = box, path, data
        self.guard, self.engine, self.reviewed = guard, engine, reviewed
        self.admission = admission

    def __call__(self, data, action, settings):
        _require(
            data == self.data
            and set(settings) == ({"session"} if action == "export" else set()),
            "The guarded purge history request changed.",
        )
        return self.engine.history_read(
            self.box,
            data,
            self.guard,
            self.reviewed,
            action,
            admission=self.admission,
            **settings,
        )

    def host_environment(self, path, data, environment):
        _require(
            path == self.path and data == self.data, "The history destination changed."
        )
        return history_reader.assert_host_safe(
            self.box, path, data, environment, lambda: 60, admission=runtime.current()
        )


def sync_and_stop(box, path, ident, engine, check_lock):
    """Return a checked stopped plan after successful sync; never remove resources."""
    check_lock()
    registration, data, guard = disposal._registered(box, path, ident)
    disposal._require_plain_history_runtime(guard)
    _require(
        runtime.current() is None
        and history_reader.current() is None
        and history_reader.EXPORTS.get() is None
        and history_recovery.FENCE.get() is None
        and box._QUIET_SYNC_BINDING.get() is None
        and box._GUARDED_PURGE_HISTORY.get() is None
        and workspace_service.live_connection() is None
        and workspace_service.quiet_history_source() is None
        and data.get("ready") is True
        and data.get("opencode_version") == guard.version
        and not data.get("devices")
        and not data.get("podman_args")
        and not data.get("restore_incomplete")
        and not runtime.entrypoint_migration.in_progress(data)
        and not runtime.entrypoint_migration.needs_bootstrap(data),
        "Guarded purge requires a settled, standard workspace and a private history pass.",
    )

    def check_registration():
        check_lock()
        _require(
            disposal._registered(box, path, ident) == (registration, data, guard)
            and workspace_identity.same_project(data, registration.project)
            and not workspace_service.controller_running(
                box, data, create_runtime=False
            ),
            "The guarded purge registration or controller changed.",
        )

    def review(observe, *, prior=None):
        check_registration()
        intent = observe()
        resources = disposal._review_resources(
            box, registration, data, engine, guard.container, reviewed=prior
        )
        check_registration()
        _require(
            observe() == intent
            and resources.container
            and resources.volume
            and resources.scope == engine.bound,
            "The guarded purge stopped resources or intent could not be verified.",
        )
        return disposal.Plan(
            registration,
            guard,
            intent,
            resources.scope,
            resources.container,
            resources.volume,
            resources.other_resources,
        )

    with control.disposal_admission(path) as observe:
        initial = review(observe)
        baseline, uncertain = initial.control
        _require(not uncertain, "The guarded purge start state is uncertain.")
        passive = _PassiveBox(box, engine, data, guard, path, baseline)
        immutable = _immutable(passive._row(), engine)
        accepted = runtime._inspect(passive, path, data, running=False, engine_env={})
        _require(
            observe() == initial.control,
            "Stop intent changed during guarded purge review.",
        )

    def current_row():
        check_registration()
        row = passive._row()
        _require(
            _immutable(row, engine) == immutable and engine.scope() == initial.scope,
            "The guarded purge store or exact resource changed.",
        )
        return row

    def before_start():
        # Admission.start has marked only this invocation's transition
        # uncertain and still holds admission. Revalidate the original
        # stopped plan (including all consumers) before touching the engine.
        observed = review(lambda: control.disposal_observation(path), prior=initial)
        _require(
            observed == replace(initial, control=(baseline, True))
            and _matches_stopped(current_row(), initial)
            and control.disposal_observation(path) == (baseline, True),
            "The guarded purge start scope or intent changed.",
        )

    passive.before_start = before_start

    def stop():
        with control.disposal_admission(path) as observe:
            row = current_row()
            if not runtime.entrypoint_migration._stopped(
                row, ("created", "configured", "exited", "stopped")
            ):
                _require(
                    history_recovery.verified_container_state(row, running=True),
                    "The guarded purge shutdown target state is unverified.",
                )
                with control.live_limit_gate(path, timeout=0) as check_limit:
                    check_limit()
                    result = engine.call("stop", "--time", "10", "--", guard.container)
                    _require(
                        result.returncode == 0
                        and result.stdout == guard.container + "\n",
                        "The guarded purge stop was not confirmed.",
                    )
            # Reuse the full stopped review (including home use, namespace,
            # writable layer and exact existence), not just Running == false.
            stopped = review(observe, prior=initial)
            _require(
                _matches_stopped(current_row(), stopped)
                and replace(stopped, container=initial.container) == initial,
                "Guarded purge could not verify the same stopped resources and intent.",
            )
            _require(
                observe() == initial.control,
                "Stop intent changed before guarded purge handoff.",
            )
            return stopped

    with runtime.pinned_host(box) as host:
        _require(
            host.digest == guard.digest
            and runtime._host_release(box, host) == guard.version,
            "The pinned host runtime does not match the guarded purge floor.",
        )
        scope = runtime.Admission(
            path,
            host,
            guard,
            guard,
            accepted,
            baseline,
            False,
            engine_env={},
            require_current_start_token=True,
        )
        marker = runtime._ACTIVE.set(scope)
        try:
            check_registration()
            _require(
                control.disposal_observation(path) == initial.control,
                "Stop intent changed before guarded purge startup.",
            )
            try:
                scope.start(passive, data)
                running = _generation(current_row())

                @contextlib.contextmanager
                def admission():
                    with control.disposal_admission(path) as observe:
                        _require(
                            observe() == initial.control
                            and _generation(current_row()) == running,
                            "Stop intent or the guarded purge running generation changed.",
                        )
                        yield

                with admission():
                    runtime.verify_container(passive, data)
                reader = _History(box, path, data, guard, engine, initial, admission)
                history = box._GUARDED_PURGE_HISTORY.set(reader)
                try:
                    box.sync_sessions(path, data, announce=False)
                finally:
                    box._GUARDED_PURGE_HISTORY.reset(history)
            finally:
                final = stop()
            return final
        finally:
            runtime._ACTIVE.reset(marker)

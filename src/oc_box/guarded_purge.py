"""History-preserving purge on one pinned local store, never label-wide."""

import contextlib
import functools
from dataclasses import dataclass, replace
import hashlib
import json
import os
import re
import stat
import subprocess
import sys

if __package__:
    from . import (
        guarded_discard as disposal,
        history_reader,
        history_recovery,
        runtime_safeguard as runtime,
        host_file_open_policy,
        stale_cleanup,
        workspace_control as control,
        workspace_identity,
        workspace_podman,
        workspace_preferences,
        workspace_service,
        workspace_uninstall as registry,
    )
else:
    import guarded_discard as disposal
    import history_reader
    import history_recovery
    import host_file_open_policy
    import runtime_safeguard as runtime
    import stale_cleanup
    import workspace_control as control
    import workspace_identity
    import workspace_podman
    import workspace_preferences
    import workspace_service
    import workspace_uninstall as registry


_require = disposal._require
_MAX_ARCHIVES = 10000
_MAX_ARCHIVE_BYTES = 128 * 1024 * 1024


@dataclass(frozen=True)
class _StoppedPass:
    engine: object
    plan: disposal.Plan
    immutable: tuple
    generation: disposal._RunningGeneration
    history: "_ArchiveProof"
    cover: disposal._ProjectCover | None = None


@dataclass(frozen=True)
class _ArchiveLink:
    source: str
    archive: str
    digest: str


@dataclass(frozen=True)
class _ArchiveProof:
    inventory: tuple
    links: tuple
    snapshot: tuple


def _archive_routes(box, data, sources):
    _require(
        type(sources) is tuple
        and len(sources) <= _MAX_ARCHIVES
        and all(
            type(sid) is str and re.fullmatch(r"ses[A-Za-z0-9_-]{1,125}", sid)
            for sid in sources
        )
        and len(set(sources)) == len(sources),
        "Guarded purge could not verify a unique native source inventory.",
    )
    routes = {sid: box.archive_id(data["id"] + "-v2", sid, "ses") for sid in sources}
    _require(
        len(set(routes.values())) == len(routes),
        "Guarded purge could not verify unique recovery archive identities.",
    )
    return routes


def _archive_digests(box, data, inventory, links):
    routes = _archive_routes(box, data, inventory)
    _require(
        type(links) is tuple
        and len(links) == len(routes)
        and all(
            type(link) is _ArchiveLink
            and routes.get(link.source) == link.archive
            and type(link.digest) is str
            and re.fullmatch(r"[a-f0-9]{64}", link.digest)
            for link in links
        )
        and {link.source for link in links} == routes.keys(),
        "Guarded purge recovery archives do not exactly cover the native inventory.",
    )
    return {link.archive + ".json": link.digest for link in links}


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
        self.start_gate = None
        self.verify_started = None
        self.start_dispatched = False
        self.generation = None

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
        row = self._row()
        if self.generation is not None:
            _require(
                disposal._running_generation(row) == self.generation,
                "The guarded purge running generation changed.",
            )
        return row

    def podman(self, *args, **options):
        argv = args[1:] if args[:1] == ("--remote=false",) else args
        if argv == ("volume", "inspect", self.guard.volume):
            return self.engine.call("volume", "inspect", "--", self.guard.volume)
        if argv == ("start", self.guard.container):
            _require(
                self.before_start is not None
                and self.start_gate is not None
                and self.verify_started is not None
                and not self.start_dispatched,
                "No guarded purge start was admitted.",
            )
            self.before_start()
            result = self.engine.call(
                "start", "--", self.guard.container, spawn_gate=self.start_gate
            )
            _require(
                self.start_dispatched
                and result.returncode == 0
                and result.stdout == self.guard.container + "\n",
                "The guarded purge start was not confirmed.",
            )
            # Establish the only eligible generation before the normal
            # admission checks can acknowledge the uncertain start transition.
            self.generation = self.verify_started()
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
            self.inspect_owned(self.data)
            result = self.engine.call(*argv[2:])
            _require(
                result.returncode == 0,
                "The guarded purge mounts could not be accessed.",
            )
            self.inspect_owned(self.data)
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
    def __init__(
        self,
        box,
        path,
        data,
        guard,
        engine,
        reviewed,
        admission,
        generation,
        cover=None,
    ):
        self.box, self.path, self.data = box, path, data
        self.guard, self.engine, self.reviewed = guard, engine, reviewed
        self.admission = admission
        self.generation = generation
        self.cover = cover
        self.rows = None
        self.routes = {}
        self.metadata = {}
        self.transcripts = {}
        self.checked_exports = set()
        self.links = {}
        self.replacement = None

    def __call__(self, data, action, settings):
        _require(
            data == self.data
            and (
                action == "sessions"
                and not settings
                or action == "export"
                and set(settings) == {"session"}
                and settings["session"] in self.routes
                and settings["session"] not in self.links
            ),
            "The guarded purge history request changed.",
        )
        result = self.engine.history_read(
            self.box,
            data,
            self.guard,
            self.reviewed,
            action,
            admission=self.admission,
            generation=self.generation,
            **({"cover": self.cover} if self.cover is not None else {}),
            **settings,
        )
        if result.returncode:
            bridge = self.box.opencode_v2_io
            message = bridge.fixed_message(result.stderr)
            if message in (
                bridge.PURGE_HOME_SCOPE,
                bridge.PURGE_PROJECT_SCOPE,
                bridge.PURGE_INVENTORY,
                bridge.PURGE_REVERT,
                bridge.PURGE_METADATA_SCHEMA,
                bridge.PURGE_METADATA_LIMIT,
                bridge.PURGE_METADATA_PROJECTION,
                bridge.PURGE_METADATA_CHANGED,
                bridge.PURGE_TRANSCRIPT_SCHEMA,
                bridge.PURGE_TRANSCRIPT_LIMIT,
                bridge.PURGE_TRANSCRIPT_PROJECTION,
                bridge.PURGE_TRANSCRIPT_CHANGED,
            ):
                raise disposal.Refused(message)
            if action == "sessions" and message not in bridge.PENDING_MESSAGES:
                raise disposal.Refused(bridge.PURGE_INVENTORY)
        return result

    def _read_inventory(self):
        bridge = self.box.opencode_v2_io
        reply = self.box.run_v2_history(self.data, "sessions")
        try:
            proof = bridge.named_native_json(reply.stdout.encode("utf-8"))
        except ValueError:
            raise disposal.Refused(bridge.PURGE_INVENTORY) from None
        _require(
            type(proof) is dict
            and set(proof) == {"scope", "sessions"}
            and proof["scope"] == bridge.PURGE_INVENTORY_SCOPE
            and type(proof["sessions"]) is list
            and len(proof["sessions"]) <= _MAX_ARCHIVES,
            bridge.PURGE_INVENTORY,
        )
        values = self.box._validated_v2_inventory(proof["sessions"], self.data)
        for item in values:
            bridge.web_session_info(item)
            _require(
                item.keys()
                <= {
                    "id",
                    "location",
                    "time",
                    "parentID",
                    "metadataDigest",
                    "transcriptDigest",
                }
                and type(item.get("metadataDigest")) is str
                and re.fullmatch(r"[a-f0-9]{64}", item["metadataDigest"]),
                bridge.PURGE_METADATA_SCHEMA,
            )
            _require(
                type(item.get("transcriptDigest")) is str
                and re.fullmatch(r"[a-f0-9]{64}", item["transcriptDigest"]),
                bridge.PURGE_TRANSCRIPT_SCHEMA,
            )
        return values

    def inventory(self, path, data):
        _require(
            path == self.path and data == self.data and self.rows is None,
            "The guarded purge history inventory is not bound to this sync.",
        )
        self.rows = self._read_inventory()
        self.metadata = {row["id"]: row["metadataDigest"] for row in self.rows}
        self.transcripts = {row["id"]: row["transcriptDigest"] for row in self.rows}
        self.routes = _archive_routes(
            self.box, data, tuple(row["id"] for row in self.rows)
        )
        # Reject historical bindings that would cause the serial writer to
        # overwrite a different archive, including a dormant colliding source.
        prior = self.box.session_state(path)
        hosts, checkpoints = prior.get("host_sessions", {}), prior.get("synced", {})
        owners = {archive: source for source, archive in self.routes.items()}
        _require(
            type(hosts) is dict
            and type(checkpoints) is dict
            and all(type(sid) is str and type(aid) is str for sid, aid in hosts.items())
            and all(owners.get(aid, sid) == sid for sid, aid in hosts.items())
            and all(
                (sid not in hosts and sid not in checkpoints)
                or (
                    hosts.get(sid) == aid
                    and type(checkpoints.get(sid)) is str
                    and re.fullmatch(r"[a-f0-9]{64}", checkpoints[sid])
                )
                for sid, aid in self.routes.items()
            ),
            "Guarded purge found an unmatched recovery archive checkpoint.",
        )
        return self.box.refresh_sessions(path, data, inventory=self.rows)

    def verify_source_projection(self, source, exported):
        bridge = self.box.opencode_v2_io
        _require(
            source in self.metadata and source not in self.checked_exports,
            bridge.PURGE_INVENTORY,
        )
        try:
            digest = bridge._purge_native_metadata(exported["info"])[0]
            transcript = bridge._purge_transcript_signature(
                source, exported["messages"]
            )
        except bridge.FixedError as error:
            raise disposal.Refused(str(error)) from None
        _require(digest == self.metadata[source], bridge.PURGE_METADATA_CHANGED)
        _require(
            transcript == self.transcripts[source], bridge.PURGE_TRANSCRIPT_CHANGED
        )
        self.checked_exports.add(source)

    def check_archive(self, source, archived, target, checkpoint, state):
        archive = archived["info"]["id"]
        _require(
            self.routes.get(source) == archive
            and source in self.checked_exports
            and source not in self.links
            and self.box.opencode_compat.native(archived)
            and (
                checkpoint is None
                and source not in state.get("host_sessions", {})
                and not os.path.lexists(target)
                or type(checkpoint) is str
                and re.fullmatch(r"[a-f0-9]{64}", checkpoint)
                and state.get("host_sessions", {}).get(source) == archive
            ),
            "Guarded purge found an unmatched native recovery archive.",
        )

    def verified_archive(self, source, archive, digest):
        _require(
            source not in self.links and self.routes.get(source) == archive,
            "The guarded purge archive acknowledgement did not match its source.",
        )
        self.links[source] = _ArchiveLink(source, archive, digest)

    def attest_replacement(self, source, target, checkpoint):
        """Check the old private and native copies before writing either one."""
        archive = self.routes[source]
        _require(
            self.replacement is None
            and target == self.path.parent / "history" / (archive + ".json"),
            "The guarded purge archive replacement binding changed.",
        )
        try:
            with contextlib.ExitStack() as stack:
                root = stack.enter_context(control._workspace_directory(self.path))
                mount = registry._mount_id(root)
                directory, stamp = stack.enter_context(
                    registry._child_directory(root, "history", mount, owned=True)
                )
                _require(
                    not stamp[4] & 0o077,
                    "The prior guarded purge recovery archive is not private.",
                )
                fd = os.open(
                    target.name,
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                    dir_fd=directory,
                )
                with os.fdopen(fd, "rb") as stream:
                    info = os.fstat(fd)
                    original = registry._file_stamp(info)
                    _require(
                        stat.S_ISREG(info.st_mode)
                        and info.st_uid == os.geteuid()
                        and stat.S_IMODE(info.st_mode) == 0o600
                        and info.st_nlink == 1
                        and registry._mount_id(fd) == mount
                        and 0 < info.st_size <= _MAX_ARCHIVE_BYTES,
                        "The prior guarded purge recovery archive is unsafe.",
                    )
                    raw = stream.read(_MAX_ARCHIVE_BYTES + 1)
                    _require(
                        len(raw) == info.st_size
                        and hashlib.sha256(raw).hexdigest() == checkpoint,
                        "The prior guarded purge recovery archive does not match its verified checkpoint.",
                    )
                    prior = json.loads(raw)
                    self.box.validate_session_export(prior, archive)
                    _require(
                        self.box.opencode_compat.native(prior)
                        and self.box.opencode_compat.directory(prior)
                        == self.data["project"],
                        "The prior guarded purge recovery archive has unexpected provenance.",
                    )
                    self._attest_native_archive(archive, prior)
                    _require(
                        registry._file_stamp(os.fstat(fd))
                        == registry._file_stamp(
                            os.stat(
                                target.name, dir_fd=directory, follow_symlinks=False
                            )
                        )
                        == registry._file_stamp(target.lstat())
                        == original,
                        "The prior guarded purge recovery archive changed during verification.",
                    )
        except disposal.Refused:
            raise
        except (OSError, ValueError, self.box.BoxError):
            raise disposal.Refused(
                "The prior guarded purge recovery archive could not be verified."
            ) from None
        self.replacement = (source, archive, prior)

    def _attest_native_archive(self, archive, prior):
        try:
            self.box.guard_host_archive_children(self.path, self.data, archive)
            self.box.verify_host_archive(self.path, self.data, prior)
        except disposal.Refused:
            raise
        except (ValueError, self.box.BoxError):
            raise disposal.Refused(
                "The host archive no longer matches the prior verified projection. "
                "No archive replacement was authorized; preserve both copies."
            ) from None

    def attest_delete(self, source, archive):
        _require(
            self.replacement is not None and self.replacement[:2] == (source, archive),
            "No guarded purge archive replacement was authorized.",
        )
        self._attest_native_archive(archive, self.replacement[2])
        self.replacement = None

    def finish(self):
        _require(
            self.rows is not None and self.checked_exports == self.routes.keys(),
            "Guarded purge native inventory changed or was not verified.",
        )
        final = self._read_inventory()
        metadata = {row["id"]: row["metadataDigest"] for row in final}
        _require(
            metadata.keys() != self.metadata.keys() or metadata == self.metadata,
            self.box.opencode_v2_io.PURGE_METADATA_CHANGED,
        )
        transcripts = {row["id"]: row["transcriptDigest"] for row in final}
        _require(
            transcripts.keys() != self.transcripts.keys()
            or transcripts == self.transcripts,
            self.box.opencode_v2_io.PURGE_TRANSCRIPT_CHANGED,
        )
        _require(
            final == self.rows,
            "Guarded purge native inventory changed or was not verified.",
        )
        inventory, links = tuple(self.routes), tuple(self.links.values())
        digests = _archive_digests(self.box, self.data, inventory, links)
        snapshot = _archive_snapshot(
            self.box,
            self.path,
            self.data,
            validate=True,
            required=True,
            digests=digests,
        )
        return _ArchiveProof(inventory, links, snapshot)

    def host_environment(self, path, data, environment):
        _require(
            path == self.path and data == self.data, "The history destination changed."
        )
        try:
            return history_reader.assert_host_safe(
                self.box,
                path,
                data,
                environment,
                lambda: 60,
                admission=runtime.current(),
                purge_destination=True,
            )
        except self.box.BoxError as failure:
            if getattr(failure, "history_reader_category", None) == "host-legacy-auth":
                raise disposal.Refused(
                    "Guarded purge cannot verify that the host's legacy credentials "
                    "would stay untouched. Complete native OpenCode initialization "
                    "separately before retrying."
                ) from None
            raise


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
            box,
            registration,
            data,
            engine,
            guard.container,
            reviewed=prior,
            exact_pair=True,
        )
        check_registration()
        _require(
            observe() == intent
            and resources.container
            and resources.volume
            and resources.scope == engine.bound
            and not engine.labeled_networks(ident),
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
        cover = disposal._project_cover(engine, box, data, initial)
        passive = _PassiveBox(box, engine, data, guard, path, baseline)
        immutable = _immutable(passive._row(), engine)
        accepted = runtime._inspect(passive, path, data, running=False, engine_env={})
        _require(
            observe() == initial.control,
            "Stop intent changed during guarded purge review.",
        )

    def current_row():
        check_registration()
        _require(engine.scope() == initial.scope, "The guarded purge store changed.")
        row = passive._row()
        _require(
            _immutable(row, engine) == immutable,
            "The guarded purge exact resource changed.",
        )
        return row

    def before_start():
        # Admission.start has marked only this invocation's transition
        # uncertain and still holds admission. Revalidate the original
        # stopped plan (including all consumers) before touching the engine.
        observed = review(lambda: control.disposal_observation(path), prior=initial)
        if cover is not None:
            cover.recheck()
        _require(
            observed == replace(initial, control=(baseline, True))
            and _matches_stopped(current_row(), initial)
            and control.disposal_observation(path) == (baseline, True),
            "The guarded purge start scope or intent changed.",
        )

    @contextlib.contextmanager
    def start_gate():
        # Stop intent and process creation are ordered on the same short gate.
        # The full stopped review and the native start wait stay outside it.
        if cover is not None:
            cover.recheck(namespace=False)
        with control.retirement_gate(path, timeout=0):
            check_lock()
            _require(
                control.disposal_observation(path) == (baseline, True),
                "Stop intent changed before guarded purge start dispatch.",
            )
            yield
            passive.start_dispatched = True

    def verify_started():
        generation = disposal._running_generation(current_row())
        _require(
            generation is not None and generation.started_at != initial.container[2],
            "The guarded purge start did not establish a new running generation.",
        )
        return generation

    def verify_transition():
        _require(
            passive.generation is not None
            and disposal._running_generation(current_row()) == passive.generation,
            "The guarded purge running generation changed during startup verification.",
        )
        if cover is not None:
            cover.recheck()

    passive.before_start = before_start
    passive.start_gate = start_gate
    passive.verify_started = verify_started

    def stop(generation):
        with control.disposal_admission(path) as observe:
            with control.live_limit_gate(path, timeout=0) as check_limit:
                dispatched = False

                @contextlib.contextmanager
                def stop_gate():
                    nonlocal dispatched
                    check_limit()
                    _require(
                        disposal._running_generation(current_row()) == generation,
                        "The guarded purge shutdown generation changed; no substitute was stopped.",
                    )
                    yield
                    dispatched = True

                result = engine.call(
                    "stop", "--time", "10", "--", guard.container, spawn_gate=stop_gate
                )
                _require(
                    dispatched
                    and result.returncode == 0
                    and result.stdout == guard.container + "\n",
                    "The guarded purge stop was not confirmed.",
                )
            # Reuse the full stopped review (including home use, namespace,
            # writable layer and exact existence), not just Running == false.
            stopped = review(observe, prior=initial)
            _require(
                _matches_stopped(current_row(), stopped)
                and stopped.container[2] == generation.started_at
                and workspace_podman._creation_time(stopped.container[3])
                and stopped.container[3] != initial.container[3]
                and replace(stopped, container=initial.container) == initial,
                "Guarded purge could not verify the same stopped generation, resources and intent.",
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
                scope.start(passive, data, verify_transition=verify_transition)
                generation = passive.generation
                _require(
                    passive.start_dispatched and generation is not None,
                    "The guarded purge running generation was not established.",
                )

                @contextlib.contextmanager
                def admission():
                    with control.disposal_admission(path) as observe:
                        _require(
                            disposal._running_generation(current_row()) == generation
                            and observe() == initial.control,
                            "Stop intent or the guarded purge running generation changed.",
                        )
                        yield

                with admission():
                    runtime.verify_container(passive, data)
                reader = _History(
                    box,
                    path,
                    data,
                    guard,
                    engine,
                    initial,
                    admission,
                    generation,
                    cover,
                )
                history = box._GUARDED_PURGE_HISTORY.set(reader)
                try:
                    box.sync_sessions(path, data, announce=False)
                    proof = reader.finish()
                finally:
                    box._GUARDED_PURGE_HISTORY.reset(history)
            except BaseException:
                # Neither a pre-spawn refusal nor an ambiguous start return
                # grants authority to stop a running container with this ID.
                if passive.start_dispatched and passive.generation is not None:
                    stop(passive.generation)
                raise
            stopped = stop(generation)
            if cover is not None:
                cover.recheck(namespace=False)
            return _StoppedPass(engine, stopped, immutable, generation, proof, cover)
        finally:
            runtime._ACTIVE.reset(marker)


@contextlib.contextmanager
def _project_marker(box, registration, data):
    """Keep the original project and its exact, ordinary marker pinned."""
    project = registration.project
    with contextlib.ExitStack() as stack:
        pinned, info = stack.enter_context(
            workspace_podman._path_fd(project, os.geteuid(), directory=True)
        )
        stamp = workspace_podman._stamp(pinned, info, True)
        _require(
            workspace_identity.matches(data, *workspace_identity.snapshot_fd(pinned)),
            "The original guarded purge project could not be verified.",
        )
        fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=pinned)
        stack.callback(os.close, fd)
        marker_fd = os.open(
            box.MARKER, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd
        )
        stack.callback(os.close, marker_fd)
        original = os.fstat(marker_fd)
        _require(
            stat.S_ISREG(original.st_mode)
            and original.st_uid == os.geteuid()
            and not host_file_open_policy.writable_by_others(original, marker_fd)
            and original.st_nlink == 1
            and original.st_size <= 64
            and registry._mount_id(marker_fd) == stamp[2],
            "The guarded purge project marker is unsafe.",
        )
        file_stamp = registry._file_stamp(original)

        def verify():
            with workspace_podman._path_fd(project, os.geteuid(), directory=True) as (
                now,
                current,
            ):
                _require(
                    workspace_podman._stamp(now, current, True) == stamp,
                    "The guarded purge project directory changed.",
                )
            _require(
                registry._file_stamp(os.fstat(marker_fd))
                == registry._file_stamp(
                    os.stat(box.MARKER, dir_fd=fd, follow_symlinks=False)
                )
                == file_stamp,
                "The guarded purge project marker changed.",
            )

        with open(f"/proc/self/fd/{marker_fd}", "rb") as stream:
            raw = stream.read(65)
        ident = registration.workspace_id.encode("ascii")
        _require(
            raw in (ident, ident + b"\n"),
            "The guarded purge project marker does not match.",
        )

        def remove():
            verify()
            os.unlink(box.MARKER, dir_fd=fd)
            try:
                os.stat(box.MARKER, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                os.fsync(fd)
                return
            raise disposal.Refused(
                "Absence of the old project marker was not verified."
            )

        verify()
        yield verify, remove


def _archive_snapshot(box, path, data, *, validate=False, required=False, digests=None):
    """Pin archive names and stamps; validate/fsync recovery copies before rm."""
    with control._workspace_directory(path) as workspace:
        mount = registry._mount_id(workspace)
        with contextlib.ExitStack() as stack:
            try:
                directory, stamp = stack.enter_context(
                    registry._child_directory(workspace, "history", mount, owned=True)
                )
            except FileNotFoundError:
                _require(not required, "The guarded purge recovery archive is missing.")
                return None
            _require(
                not stamp[4] & 0o077,
                "The guarded purge recovery archive is not private.",
            )
            with os.scandir(directory) as entries:
                names = []
                for entry in entries:
                    _require(
                        len(names) < _MAX_ARCHIVES,
                        "The guarded purge recovery archive exceeds the review limit.",
                    )
                    names.append(entry.name)
            _require(
                digests is None or digests.keys() <= set(names),
                "A guarded purge recovery archive for the native inventory is missing.",
            )
            snapshot = []
            for name in sorted(names):
                item = os.stat(name, dir_fd=directory, follow_symlinks=False)
                expected = registry._file_stamp(item)
                _require(
                    stat.S_ISREG(item.st_mode)
                    and item.st_uid == os.geteuid()
                    and not item.st_mode & 0o077
                    and item.st_nlink == 1
                    and item.st_size <= _MAX_ARCHIVE_BYTES
                    and name.endswith(".json"),
                    "The guarded purge recovery archive contains an unsafe entry.",
                )
                digest = digests.get(name) if digests is not None else None
                if validate or digest is not None:
                    pinned = os.open(
                        name,
                        os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,
                        dir_fd=directory,
                    )
                    try:
                        _require(
                            registry._file_stamp(os.fstat(pinned)) == expected
                            and registry._mount_id(pinned) == mount,
                            "A guarded purge recovery archive changed.",
                        )
                        with open(f"/proc/self/fd/{pinned}", "rb") as stream:
                            if validate:
                                raw = stream.read(item.st_size + 1)
                                _require(
                                    len(raw) == item.st_size,
                                    "A guarded purge recovery archive size changed.",
                                )
                                if digest is not None:
                                    _require(
                                        hashlib.sha256(raw).hexdigest() == digest,
                                        "Guarded purge recovery archive bytes do not match the verified sync.",
                                    )
                                archive = json.loads(raw)
                                ident = name[:-5]
                                box.validate_session_export(archive, ident)
                                native = box.opencode_compat.native(archive)
                                namespace = data["id"] + ("-v2" if native else "")
                                prefix = (
                                    "ses_"
                                    + hashlib.sha256(namespace.encode()).hexdigest()[
                                        :12
                                    ]
                                    + "_"
                                )
                                _require(
                                    ident.startswith(prefix)
                                    and (digest is None or native)
                                    and box.opencode_compat.directory(archive)
                                    == data["project"],
                                    "The guarded purge recovery archive has unexpected provenance.",
                                )
                                os.fsync(stream.fileno())
                            else:
                                actual, remaining = hashlib.sha256(), item.st_size
                                while remaining:
                                    chunk = stream.read(min(remaining, 65536))
                                    _require(
                                        chunk,
                                        "A guarded purge recovery archive size changed.",
                                    )
                                    actual.update(chunk)
                                    remaining -= len(chunk)
                                _require(
                                    not stream.read(1) and actual.hexdigest() == digest,
                                    "Guarded purge recovery archive bytes do not match the verified sync.",
                                )
                            _require(
                                registry._file_stamp(os.fstat(pinned))
                                == expected
                                == registry._file_stamp(
                                    os.stat(
                                        name, dir_fd=directory, follow_symlinks=False
                                    )
                                ),
                                "A guarded purge recovery archive changed during verification.",
                            )
                    finally:
                        os.close(pinned)
                snapshot.append((name, expected))
            _require(
                sorted(os.listdir(directory)) == sorted(names),
                "The guarded purge recovery archive directory changed.",
            )
            if validate:
                os.fsync(directory)
                os.fsync(workspace)
            with registry._child_directory(workspace, "history", mount, owned=True) as (
                _,
                current_stamp,
            ):
                _require(
                    current_stamp == stamp,
                    "Guarded purge recovery archive directory changed.",
                )
            return stamp, tuple(snapshot)


def _dispose_verified(
    box, path, engine, proof, data, check_lock, marker, retirement, *, record
):
    """Dispose one exact object at a time; the final move keeps the evidence."""
    reviewed = proof.plan
    _require(
        proof.engine is engine
        and reviewed.scope == engine.bound
        and reviewed.container is not None
        and type(proof.generation) is disposal._RunningGeneration
        and reviewed.container[2] == proof.generation.started_at
        and reviewed.volume is not None
        and disposal._project_cover_matches(
            proof.cover, engine, data, box.container_project(data), reviewed.volume
        )
        and reviewed.control[1] is False,
        "The guarded purge stopped proof is not bound to this engine.",
    )
    registration, guard = reviewed.registration, reviewed.guard
    ident = registration.workspace_id
    check_marker, remove_marker = marker
    check_retirement, retire = retirement
    _require(
        type(proof.history) is _ArchiveProof,
        "Guarded purge requires verified native history before disposal.",
    )
    digests = _archive_digests(box, data, proof.history.inventory, proof.history.links)
    evidence = proof.history.snapshot
    _require(
        _archive_snapshot(box, path, data, required=True, digests=digests) == evidence,
        "Guarded purge recovery archives changed after synchronization.",
    )

    with control.disposal_admission(path) as observe:

        def check_local():
            check_lock()
            check_marker()
            check_retirement()
            _require(
                disposal._registered(box, path, ident) == (registration, data, guard)
                and observe() == reviewed.control
                and not workspace_service.controller_running(
                    box, data, create_runtime=False
                ),
                "The guarded purge registration, controller, or stop intent changed.",
            )

        def check_stopped(expected):
            (row,) = engine.inspect("container", (guard.container,))
            _require(
                _immutable(row, engine) == proof.immutable
                and _matches_stopped(row, expected)
                and row["State"]["StartedAt"] == proof.generation.started_at,
                "The exact stopped guarded purge container changed.",
            )

        def check_archives():
            _require(
                _archive_snapshot(box, path, data, required=True) == evidence,
                "Guarded purge recovery archives changed.",
            )

        def check(expected):
            check_local()
            resources = disposal._review_resources(
                box,
                registration,
                data,
                engine,
                guard.container,
                reviewed=reviewed,
                exact_pair=True,
            )
            _require(
                resources
                == disposal.Resources(
                    expected.scope,
                    expected.container,
                    expected.volume,
                    expected.other_resources,
                )
                and not engine.labeled_networks(ident),
                "The exact guarded purge resources changed or their absence was not verified.",
            )
            if expected.container is not None:
                check_stopped(expected)
            if expected.volume is not None and proof.cover is not None:
                proof.cover.recheck(namespace=False)
            check_local()
            check_archives()

        expected = reviewed
        for kind, target in (("container", guard.container), ("volume", guard.volume)):
            with control.live_limit_gate(path, timeout=0) as check_limit:
                check(expected)

                @contextlib.contextmanager
                def spawn():
                    if kind == "container":
                        check_stopped(expected)
                    if proof.cover is not None:
                        proof.cover.recheck(namespace=False)
                    check_archives()
                    # Publish stop intent independently of rm completion.
                    # The gate orders only this checked process creation.
                    with control.retirement_gate(path, timeout=0):
                        check_limit()
                        check_local()
                        record("removal")
                        yield

                engine.remove(kind, target, spawn_gate=spawn)
                expected = replace(expected, **{kind: None})
                check(expected)

        with (
            workspace_preferences._directory(path, ident) as preferences,
            workspace_preferences._locked(preferences),
        ):
            check(expected)
            with control.retirement_gate(path, timeout=0):
                check_local()
                record("retirement")
                # Keep the project discoverable from its active marker if
                # registry retirement is refused, uncertain, or rolled back.
                retire(restore_active_on_failure=True)
                record("marker")
                remove_marker()


def purge(box, path, selected, args, *, before_effects=None):
    """Guarded plain purge dispatch, separate from discard and stale cleanup."""
    if before_effects is None:
        with box._ordinary_workspace_route(path, selected, "purge") as recheck:
            return purge(box, path, selected, args, before_effects=recheck)
    stage = None

    def record(value):
        nonlocal stage
        stage = value

    try:
        disposal._require_host()
        _require(
            not (
                args.all
                or args.delete_sessions
                or getattr(args, "discard_unsynced", False)
                or args.new
                or args.resume
                or args.import_session
                or args.distro
                or args.cpus
                or args.memory
                or args.pids_limit is not None
                or args.device
                or args.podman_arg
                or args.clear_devices
                or args.clear_podman_args
                or args.model
            ),
            "Guarded plain purge accepts only a workspace selector and optional --yes.",
        )
        try:
            box.dependencies.require("history")
        except box.dependencies.DependencyError as exc:
            raise disposal.Refused(str(exc)) from None
        root = box.state_root()
        ident = selected["id"]
        _require(
            path == root / "workspaces" / ident / "workspace.json",
            "The guarded purge registration pathname changed.",
        )
        registration, data, guard = disposal._registered(box, path, ident)
        _require(data == selected, "The selected guarded purge registration changed.")
        disposal._require_plain_history_runtime(guard)
        with (
            disposal._workspace_lock(path, registration) as check_lock,
            _project_marker(box, registration, data) as marker,
        ):

            def recheck():
                check_lock()
                before_effects()
                marker[0]()

            keep_factory_work = functools.partial(
                disposal._require_no_factory_work,
                path,
                data,
                getattr(args, "discard_factory_results", False),
            )
            recheck()
            _require(
                disposal._registered(box, path, ident) == (registration, data, guard),
                "The guarded purge registration changed.",
            )
            _archive_snapshot(box, path, data)
            keep_factory_work()
            if (
                not args.yes
                and input(
                    "Sync final history, remove the exact guarded container and private home, "
                    f"and retire their registration? Project files and host history are kept. Type {ident[:8]} to confirm: "
                )
                != ident[:8]
            ):
                raise disposal.Refused("Guarded purge cancelled.")
            recheck()
            with (
                stale_cleanup._retirement(
                    root, registration, create=True
                ) as retirement,
                disposal.Engine(box) as engine,
            ):
                proof = sync_and_stop(box, path, ident, engine, recheck)
                _require(
                    proof.plan.registration == registration
                    and proof.plan.guard == guard,
                    "The guarded purge registration changed before removal.",
                )
                keep_factory_work()
                _dispose_verified(
                    box,
                    path,
                    engine,
                    proof,
                    data,
                    recheck,
                    marker,
                    retirement,
                    record=record,
                )
        print(
            "Guarded workspace purged. Project files, host history, and private recovery evidence retained."
        )
        return 0
    except KeyboardInterrupt:
        if stage:
            print(
                "Guarded purge interrupted after a removal or retirement request; inspect what remains.",
                file=sys.stderr,
            )
        raise
    except (
        OSError,
        ValueError,
        RecursionError,
        KeyError,
        TypeError,
        IndexError,
        AttributeError,
        EOFError,
        subprocess.SubprocessError,
        box.BoxError,
        stale_cleanup.backups.BackupError,
    ) as exc:
        detail = (
            str(exc)
            if isinstance(exc, disposal.Refused)
            else "Guarded purge verification did not complete."
        )
        if stage == "removal":
            detail += " No further removal was attempted. The active registration and recovery evidence were retained; inspect what remains."
        elif stage == "retirement":
            detail += " Exact resource absence was verified, but metadata retirement was not confirmed. Inspect the active and retired recovery records."
        elif stage == "marker":
            detail += (
                " Exact resource absence and registration retirement were verified, "
                "but removal of the old project marker was not confirmed. "
                "Inspect the marker and retired recovery record before starting."
            )
        error = box.BoxError(detail)
        error.nothing_removed = stage is None
        raise error from None

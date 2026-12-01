"""Private, read-only preflight for Studio restore on the stopped original.

The caller supplies the original, independently verified stopped container's
mount projection and host-side pins. A successful check is evidence about
that committed store image only. It cannot establish native Location,
authorize a writer, or substitute for post-import and cleanup verification.
"""

from contextlib import closing
from dataclasses import dataclass, field
from enum import Enum
import os
from pathlib import Path, PurePosixPath
import sqlite3
import subprocess
from threading import Lock
from time import monotonic

if __package__:
    from . import (
        history_overlap_writer,
        history_recovery,
        session_backups,
        studio_session_provenance,
        workspace_control,
        workspace_identity,
        workspace_service,
    )
    from . import web_studio_guest_durable_fence as fence
    from . import web_studio_guest_live_history as history
    from . import web_studio_guest_owner as owner
    from . import web_studio_guest_prepared_profile as prepared
    from . import web_studio_guest_restore_delta as delta
    from . import web_studio_guest_root_preflight as root
else:
    import history_overlap_writer
    import history_recovery
    import session_backups
    import studio_session_provenance
    import workspace_control
    import workspace_identity
    import workspace_service
    import web_studio_guest_durable_fence as fence
    import web_studio_guest_live_history as history
    import web_studio_guest_owner as owner
    import web_studio_guest_prepared_profile as prepared
    import web_studio_guest_restore_delta as delta
    import web_studio_guest_root_preflight as root


_REFUSAL = "stopped-restore-preflight-unverified"
_NATIVE_PROTOCOL = 1
_NATIVE_REPLY_LIMIT = 8192
_NATIVE_INPUT_LIMIT = 32 * 1024 * 1024
_NATIVE_MAX_SECONDS = 45
_NATIVE_REFUSALS = frozenset(
    {
        "invalid-request",
        "scope-mismatch",
        "store-mismatch",
        "store-unavailable",
        "incompatible-store",
        "key-conflict",
        "readback-mismatch",
    }
)


def _require(condition):
    if not condition:
        raise session_backups.SessionBackupError(_REFUSAL)


def _native_reply(exit_code, output):
    _require(
        type(exit_code) is int
        and type(output) is bytes
        and 1 <= len(output) <= _NATIVE_REPLY_LIMIT
        and output.endswith(b"\n")
        and output.count(b"\n") == 1
    )
    row = session_backups._decode(output[:-1].decode("utf-8"))
    _require(
        type(row) is dict
        and type(row.get("version")) is int
        and row["version"] == _NATIVE_PROTOCOL
    )
    return row


def _native_limits(exit_code, output):
    row = _native_reply(exit_code, output)
    _require(
        exit_code == 0
        and row.keys() == {"version", "status", "atomic", "limits"}
        and row["status"] == "capabilities"
        and row["atomic"] is True
        and type(limits := row["limits"]) is dict
        and limits.keys() == {"bytes", "sessions", "messages"}
        and all(
            type(value) is int and 0 < value <= 2**31 - 1 for value in limits.values()
        )
    )
    return limits


class NativeAcknowledgment(Enum):
    ACCEPTED = "accepted"
    REFUSED = "refused"
    UNCONFIRMED = "unconfirmed"


class WriterLocation(Enum):
    GUEST = "guest"
    HOST_SAME_PATH = "host-same-path"


@dataclass(frozen=True, slots=True)
class NativeExchange:
    acknowledgment: NativeAcknowledgment
    reaped: bool


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _NativeRequest:
    payload: bytes
    fresh_ids: tuple
    _spent: Lock = field(default_factory=Lock, init=False)

    def exchange(self, child, pidfd, *, deadline):
        """Send once on the owned direct writer's pipes and require exact reap.

        The caller has already pinned the writer and durably recorded intent.
        On lost/truncated output or cleanup failure, reconcile those original
        IDs with the same stopped database. Neither an unconfirmed reply nor a
        timeout authorizes another launch, forced cleanup, or release.
        """
        uncertain = NativeAcknowledgment.UNCONFIRMED
        reaped = False

        def exact_reap(until):
            nonlocal reaped
            reaped = history_overlap_writer._exact_wait(child, held_pidfd, until)
            return reaped

        try:
            now = monotonic()
            _require(
                self._spent.acquire(blocking=False)
                and type(child) is subprocess.Popen
                and child.returncode is None
                and all(
                    pipe is not None and not pipe.closed
                    for pipe in (child.stdin, child.stdout, child.stderr)
                )
                and type(pidfd) is int
                and pidfd >= 0
                and type(deadline) in (int, float)
                and now < deadline <= now + _NATIVE_MAX_SECONDS
            )
            held_pidfd = os.dup(pidfd)
            try:
                # Bind the actual wait to this direct child before writing any
                # private input. The original owner keeps its own pidfd.
                _require(
                    os.readlink(f"/proc/self/fd/{held_pidfd}") == "anon_inode:[pidfd]"
                )
                with open(f"/proc/self/fdinfo/{held_pidfd}", "rb") as info:
                    fields = info.read(4096).splitlines()
                _require(f"Pid:\t{child.pid}".encode("ascii") in fields)
                output, errors = history_recovery._bounded_exchange(
                    child,
                    self.payload,
                    deadline - monotonic(),
                    (_NATIVE_REPLY_LIMIT, 1),
                    reap=exact_reap,
                )
                result = (
                    uncertain
                    if errors
                    else self.acknowledgment(child.returncode, output)
                )
                return NativeExchange(result, reaped)
            finally:
                os.close(held_pidfd)
        except Exception:
            return NativeExchange(uncertain, reaped)

    def acknowledgment(self, exit_code, output):
        """Check the exact reaped writer's reply, independently of final readback."""
        try:
            row = _native_reply(exit_code, output)
            if (
                exit_code == 0
                and row.keys() == {"version", "status", "ids"}
                and row["status"] == "ok"
                and row["ids"] == list(self.fresh_ids)
            ):
                return NativeAcknowledgment.ACCEPTED
            if (
                exit_code == 1
                and row.keys() == {"version", "status", "reason", "ids"}
                and row["status"] == "refused"
                and type(row["reason"]) is str
                and row["reason"] in _NATIVE_REFUSALS
                and row["ids"] == []
            ):
                return NativeAcknowledgment.REFUSED
        except Exception:
            pass
        return NativeAcknowledgment.UNCONFIRMED


def _check_project(db, source):
    # This is the existing stock Git-root restore profile. A matching row is
    # persisted evidence; it does not resolve a cold native Location.
    _require(
        db.execute("PRAGMA main.table_list('project')").fetchmany(2)
        == [("main", "project", "table", len(root._PROJECT_LAYOUT), 0, 0)]
    )
    history.history._table_schema(
        db, "project", root._PROJECT_LAYOUT, "restore-project"
    )
    _require(
        db.execute(
            "SELECT +id, +worktree, +vcs, +sandboxes, +time_archived"
            " FROM main.project NOT INDEXED WHERE id = ? COLLATE BINARY"
            " OR worktree = ? COLLATE BINARY LIMIT 2",
            (source.project, source.directory),
        ).fetchall()
        == [(source.project, source.directory, "git", "[]", None)]
    )
    _require(
        db.execute(
            "SELECT +project_id, +directory, +path, +workspace_id"
            " FROM main.session_v2 WHERE id = ? COLLATE BINARY LIMIT 2",
            (source.root,),
        ).fetchall()
        == [(source.project, source.directory, "", None)]
    )


def _check_import_history(requests, source):
    location = {"directory": source.directory}

    def same_location(value):
        return (
            type(value) is dict
            and value.get("location") == location
            and value.get("projectID") == source.project
            and value.get("subpath", "") == ""
        )

    for request in requests:
        seen = set()
        for message in request["messages"]:
            if message["type"] == "location-switched":
                _require(
                    same_location(message) and same_location(message.get("previous"))
                )
            elif message["type"] == "assistant":
                _require(not message.get("snapshot"))
            elif message["type"] == "compaction":
                # Provider windows can replay opaque asset references. A
                # textual summary may keep only earlier messages in its own
                # restored history, where native reconstructs the kept text.
                native = message.get("native")
                metadata = message.get("metadata")
                _require(
                    (
                        native is None
                        or (type(native) is dict and "messages" not in native)
                    )
                    and (
                        metadata is None
                        or (
                            type(metadata) is dict
                            and (
                                "keepID" not in metadata
                                or (
                                    type(metadata["keepID"]) is str
                                    and metadata["keepID"] in seen
                                )
                            )
                        )
                    )
                )
            seen.add(message["id"])


def _check_image(pins, source, approval, key, deadline, *, after=False):
    # Never open the original SQLite files with SQLite. The bounded image
    # includes committed WAL data or refuses; it cannot create sidecars.
    image = root._image(pins, deadline)
    with closing(sqlite3.connect(":memory:", timeout=0)) as db:
        db.deserialize(bytes(image))
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=MEMORY")
        with delta._bounded(db, deadline):
            _require(db.execute("PRAGMA integrity_check(1)").fetchone() == ("ok",))
            history._durable_quiet(db)
            delta._check_schema(db)
            _check_project(db, source)
            if after:
                # The shared delta checks fresh IDs and their local scope;
                # the stopped writer must also leave their permissions empty.
                for ident in approval[2]:
                    delta._budget(deadline)
                    _require(
                        db.execute(
                            "SELECT +permission FROM main.session_v2"
                            " WHERE id = ? COLLATE BINARY LIMIT 2",
                            (ident,),
                        ).fetchall()
                        in ([(None,)], [("[]",)])
                    )
            return (
                delta._stamp(db, deadline)[1],
                delta._read(db, approval, key, deadline, after=after),
                delta._other_tables(db, key, deadline),
            )


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _Preflight:
    """Same-lock baseline; keep its original pin context open through readback."""

    _registration: Path
    _held: tuple
    _lock: tuple
    _stop_token: str
    _pins: prepared._Pins
    _source: studio_session_provenance._Source
    _review: studio_session_provenance.RestoreInput
    _home: PurePosixPath
    _database: PurePosixPath
    _writer_location: WriterLocation
    _approval: tuple
    _key: bytes
    _before: tuple
    _reservation: fence._StoppedRestoreReservation | None

    @property
    def fresh_ids(self):
        return tuple(self._approval[2])

    def _check_lock(self, deadline):
        delta._budget(deadline)
        _require(
            workspace_service.LIFECYCLE_LOCK.get() is self._held
            and workspace_service._original_lifecycle_context()
            and workspace_service.live_connection() is None
            and owner._lock_stamp(self._registration, self._held[1]) == self._lock
            and workspace_control.unchanged(self._registration, self._stop_token)
        )

    def _check_request_current(self, deadline):
        self._check_lock(deadline)
        if self._reservation is not None:
            target = self._reservation._target
            _require(
                self._reservation.check_pending(target, deadline=deadline) is target
            )

    def native_request(
        self, *, state_root, data, capability_exit, capability_reply, deadline
    ):
        """Spend the reviewed input for the scoped one-shot native stdin request.

        Capability bytes alone are not authorization. The private caller binds
        them to its exact executable and retains the original stopped owner,
        resource pins, and writer admission through dispatch and reap.
        """
        review, original = self._review, self._pins
        try:
            self._check_request_current(deadline)
            limits = _native_limits(capability_exit, capability_reply)
            source, payload, count = review._checked_review(
                state_root, self._registration, data
            )
            _require(
                source is self._source
                and data["home"] == str(self._home)
                and count <= limits["sessions"]
                and original.evidence.wal is None
                and original.evidence.shm is None
            )
            original.check(deadline)
            requests = session_backups._decode_studio_root_requests(
                payload,
                member_count=count,
                workspace=source.workspace,
                project=source.project,
                directory=source.directory,
            )
            _require(
                tuple(item["info"]["id"] for item in requests) == self.fresh_ids
                and sum(len(item["messages"]) for item in requests)
                <= limits["messages"]
            )
            device, inode = original.evidence.database[:2]
            body = session_backups._json(
                {
                    "version": _NATIVE_PROTOCOL,
                    "database": {
                        "path": str(self._database),
                        "device": str(device),
                        "inode": str(inode),
                    },
                    "scope": {
                        "directory": source.directory,
                        "projectID": source.project,
                        "subpath": "",
                    },
                    "sessions": [
                        {
                            # The native one-shot wire requires the empty
                            # privilege field to be absent.
                            "info": {
                                key: value
                                for key, value in item["info"].items()
                                if key != "permissions"
                            },
                            "messages": item["messages"],
                        }
                        for item in requests
                    ],
                },
                min(limits["bytes"], _NATIVE_INPUT_LIMIT),
            )
            original.check(deadline)
            self._check_request_current(deadline)
            return _NativeRequest(body, self.fresh_ids)
        except Exception:
            pass
        finally:
            review.close()
        raise session_backups.SessionBackupError(
            "stopped-restore-native-request-unverified"
        ) from None

    def verify_delta(self, pins, *, deadline):
        """Check stopped endpoint rows; native readback and custody are separate."""
        try:
            original = self._pins

            def recheck():
                self._check_lock(deadline)
                original.check_roots(deadline)
                _require(
                    type(pins) is prepared._Pins
                    and not pins._guest
                    and pins._paths == original._paths
                    and pins._mounts == original._mounts
                    and pins.evidence.roots[:7] == original.evidence.roots[:7]
                    and prepared._stamp(os.fstat(original.sqlite[0]))
                    == pins.evidence.database[:3]
                    == original.evidence.database[:3]
                    and (
                        self._writer_location is WriterLocation.GUEST
                        or (pins.evidence.wal is None and pins.evidence.shm is None)
                    )
                )
                pins.check(deadline)

            recheck()
            _require(
                _check_image(
                    pins,
                    self._source,
                    self._approval,
                    self._key,
                    deadline,
                    after=True,
                )
                == self._before
            )
            recheck()
            return self.fresh_ids
        except Exception:
            pass
        raise session_backups.SessionBackupError(
            "stopped-restore-delta-unverified"
        ) from None


def preflight(
    restore_input,
    *,
    state_root,
    registration,
    data,
    stop_token,
    pins,
    mount_signature,
    native_version,
    deadline,
    reservation=None,
    writer_location=WriterLocation.GUEST,
):
    """Record the reviewed fresh IDs and stopped-store rows, or spend the input.

    The private caller holds the original lifecycle lock and engine/resource
    custody. This verifies the archive receipt, exact persisted scope, quiet
    durable state and absence of the fresh session/message/aggregate keys.
    The archive decoder refuses unaudited user-file/tool-file import effects.
    The check neither changes the archive nor starts or contacts native.
    Before dispatch, a coupled stop may carry the original restore reservation
    through this check instead of requiring an absent managed fence.
    Host mode supplies only the exact original DB's backing pathname and
    requires the host and guest project paths to be identical. This does not
    qualify the host process boundary or authorize a writer.
    """
    if (
        type(restore_input) is not studio_session_provenance.RestoreInput
        or not restore_input.pending()
    ):
        raise session_backups.SessionBackupError(_REFUSAL)
    try:
        delta._budget(deadline)
        registration = Path(registration)
        held = workspace_service.LIFECYCLE_LOCK.get()
        _require(
            type(held) is tuple
            and held[0] == registration
            and workspace_service._original_lifecycle_context()
        )
        lock = owner._lock_stamp(registration, held[1])
        before = restore_input._checked_review(state_root, registration, data)
        source, payload, count = before
        _require(
            data.get("ready") is True
            and not data.get("restore_incomplete")
            and not data.get("devices")
            and not data.get("podman_args")
            and type(native_version) is str
            and native_version == data.get("opencode_version") == history._VERSION
            and source.subpath == ""
            and data["container"] == "oc-box-" + source.workspace
            and type(pins) is prepared._Pins
            and pins._guest is False
            and type(mount_signature) is tuple
            and len(mount_signature) == 4
            and mount_signature[:2] == (data["project"], source.directory)
            and source.directory == data.get("container_project", data["project"])
            and mount_signature[3] == data["home"]
            and mount_signature[::2] == pins._paths
            and Path(pins._paths[1]).parts[-2:]
            == ("oc-box-home-" + source.workspace, "_data")
            and data["home_volume"] == "oc-box-home-" + source.workspace
            and workspace_identity.matches(
                data, *workspace_identity.snapshot_fd(pins.cwd)
            )
            and type(stop_token) is str
            and type(writer_location) is WriterLocation
        )
        _, home = prepared._locations(source.directory, data["home"], guest=True)
        if writer_location is WriterLocation.HOST_SAME_PATH:
            _require(
                source.directory == data["project"]
                and pins.evidence.database[2] & 0o077 == 0
            )
            database_home = prepared._path(pins._paths[1])
        else:
            database_home = home
        database = database_home / ".local/share/opencode" / prepared._DB
        if reservation is not None:
            _require(
                type(reservation) is fence._StoppedRestoreReservation
                and reservation.path == registration
                and reservation.workspace == source.workspace
                and reservation.baseline == stop_token
                and reservation._held is held
            )

        def recheck(observe):
            _require(
                workspace_service.LIFECYCLE_LOCK.get() is held
                and workspace_service._original_lifecycle_context()
                and workspace_service.live_connection() is None
                and owner._lock_stamp(registration, held[1]) == lock
                and observe() == (stop_token, False)
            )
            if reservation is None:
                _require(
                    fence.lookup(registration, source.workspace).status
                    is fence.Status.ABSENT
                )
            else:
                target = reservation._target
                _require(reservation.check_pending(target, deadline=deadline) is target)
            delta._budget(deadline)

        # Borrow the read-only stop observation that rechecks the original
        # admission inode. Holding it does not authorize disposal or a writer.
        with workspace_control.disposal_admission(registration, timeout=0) as observe:
            recheck(observe)
            pins.check(deadline)
            requests = session_backups._decode_studio_root_requests(
                payload,
                member_count=count,
                workspace=source.workspace,
                project=source.project,
                directory=source.directory,
            )
            _require(
                requests[0]["info"]["metadata"]["oc-box.session-backup"]["source"]["id"]
                == source.root
            )
            _check_import_history(requests, source)
            planned = tuple(
                (
                    item["info"]["id"],
                    item["info"].get("parentID"),
                    tuple(message["id"] for message in item["messages"]),
                )
                for item in requests
            )
            approval = (
                source.project,
                source.directory,
                *delta._approved(source.project, source.directory, planned, deadline),
            )
            _require(
                reservation is None
                or reservation._target.fresh_ids == tuple(approval[2])
            )
            key = os.urandom(32)
            baseline = _check_image(pins, source, approval, key, deadline)
            pins.check(deadline)
            _require(
                restore_input._checked_review(state_root, registration, data) == before
            )
            recheck(observe)
            return _Preflight(
                registration,
                held,
                lock,
                stop_token,
                pins,
                source,
                restore_input,
                home,
                database,
                writer_location,
                approval,
                key,
                baseline,
                reservation,
            )
    except KeyboardInterrupt:
        restore_input.close()
        raise
    except Exception:
        restore_input.close()
    raise session_backups.SessionBackupError(_REFUSAL) from None

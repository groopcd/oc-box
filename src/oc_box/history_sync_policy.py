"""Admission and fast-path selection for a history sync pass."""

import contextlib
from typing import NamedTuple

if __package__:
    from . import (
        history_reader,
        history_recovery,
        opencode_compat,
        runtime_safeguard,
        workspace_service,
    )
else:
    import history_reader
    import history_recovery
    import opencode_compat
    import runtime_safeguard
    import workspace_service


class LiveSyncHandoff(NamedTuple):
    """Destination checks carried from the owning client into exit recovery."""

    force_full: object
    force_reimport: frozenset[str]

    @contextlib.contextmanager
    def bind(self, box):
        full = box._QUIT_FORCE_FULL_SESSIONS.set(self.force_full)
        reimport = box._QUIT_FORCE_REIMPORT_SESSIONS.set(self.force_reimport)
        try:
            yield
        finally:
            box._QUIT_FORCE_REIMPORT_SESSIONS.reset(reimport)
            box._QUIT_FORCE_FULL_SESSIONS.reset(full)


def collect_live_sync_handoff(box, sync, stopped, source_changed):
    def valid_sessions(values):
        if not isinstance(values, (list, tuple, set, frozenset)):
            return frozenset()
        return frozenset(sid for sid in values if box.valid_session_id(sid))

    status = stopped if isinstance(stopped, dict) else {}
    uncertain = valid_sessions(status.get("host_uncertain_sessions"))
    touched = valid_sessions(status.get("touched_sessions"))
    read_touched = getattr(sync, "touched_sessions", None)
    read_uncertain = getattr(sync, "host_uncertain_sessions", None)
    if callable(read_touched):
        touched |= valid_sessions(read_touched())
    if callable(read_uncertain):
        uncertain |= valid_sessions(read_uncertain())
    write_clean = sync is None or (
        not sync.is_alive()
        and status.get("write_clean", status.get("clean_stop")) is True
    )
    return LiveSyncHandoff(
        frozenset(source_changed) | touched | uncertain
        if write_clean
        else box._QUIT_FORCE_ALL,
        uncertain,
    )


def _eligible_export_digest(
    box,
    data,
    state,
    ident,
    archives,
    *,
    allow_background=False,
    verified_archives=None,
    verified_archive_keys=None,
):
    reader = history_reader.current()
    guarded_purge = box._GUARDED_PURGE_HISTORY.get()
    live = workspace_service.live_connection()
    recovery_ok = (
        reader is not None
        and box._LIVE_EXPORT_WORKER.get() is not None
        and box._recovery_reader_eligible(
            data, reader, live, audited=False, guarded_purge=guarded_purge
        )
    )
    if (
        (
            not recovery_ok
            and (reader is not None or history_recovery.FENCE.get() is not None)
        )
        or guarded_purge is not None
        or runtime_safeguard.current() is not None
        or (not allow_background and box._LIVE_EXPORT_WORKER.get() is None)
        or opencode_compat.major(data.get("opencode_version", "1.0.0")) != 2
    ):
        return None
    checkpoint = state.get("synced", {}).get(ident)
    host_id = state.get("host_sessions", {}).get(ident)
    digests = state.get("export_digests")
    entry = digests.get(ident) if isinstance(digests, dict) else None
    if (
        not box._valid_sha256(checkpoint)
        or not box.valid_session_id(host_id)
        or not isinstance(entry, dict)
        or not box._valid_sha256(entry.get("sha256"))
        or type(entry.get("size")) is not int
        or entry["size"] <= 0
        or entry.get("ctx")
        != box._export_digest_context(data, ident, host_id, checkpoint)
    ):
        return None
    target = archives / (host_id + ".json")
    if verified_archive_keys is not None:
        cache_key = (target, checkpoint, entry["size"])
        if cache_key in verified_archive_keys:
            return entry["sha256"] if verified_archive_keys[cache_key] is True else None
    if verified_archives is not None and ident in verified_archives:
        if verified_archives[ident] is not True:
            return None
        db_hashes = state.get("db_hashes")
        db_entry = db_hashes.get(ident) if isinstance(db_hashes, dict) else None
        if isinstance(db_entry, dict) and db_entry.get("size") == entry["size"]:
            return entry["sha256"]
    if not box._archive_matches_checkpoint(target, checkpoint, entry["size"]):
        return None
    return entry["sha256"]


def _recovery_reader_eligible(
    box, data, reader, live, *, audited=False, guarded_purge=None
):
    """True only for a live, non-audited, fenced post-stop Reader matching this workspace."""
    reader_cls = getattr(history_reader, "Reader", None)
    fence = history_recovery.FENCE.get()
    ws_id = data.get("id")
    container_id = data.get("container")
    return (
        isinstance(ws_id, str)
        and bool(ws_id)
        and isinstance(container_id, str)
        and bool(container_id)
        and opencode_compat.major(data.get("opencode_version", "1.0.0")) == 2
        and not audited
        and guarded_purge is None
        and box._GUARDED_PURGE_HISTORY.get() is None
        and runtime_safeguard.current() is None
        and box._QUIET_SYNC_BINDING.get() is None
        and workspace_service.quiet_history_source() is None
        and isinstance(reader_cls, type)
        and isinstance(reader, reader_cls)
        and getattr(reader, "audited_host", None) is None
        and not getattr(reader, "audited_startup", False)
        and getattr(reader, "_runtime_digest", None) is None
        and isinstance(fence, tuple)
        and len(fence) == 2
        and isinstance(fence[1], history_recovery.Source)
        and fence[1].container_id == container_id
        and fence[1].runtime_digest is None
        and isinstance(reader.child, box._SUBPROCESS_POPEN)
        and reader.child.poll() is None
        and isinstance(getattr(reader, "data", None), dict)
        and reader.data.get("id") == ws_id
        and reader.data.get("container") == container_id
        and reader.data.get("home") == data.get("home")
        and box.container_project(reader.data) == box.container_project(data)
        and reader.data.get("opencode_version") == data.get("opencode_version")
        and isinstance(getattr(reader, "connection", None), dict)
        and isinstance(live, dict)
        and live.get("workspace") == ws_id
        and {k: reader.connection.get(k) for k in ("url", "password")}
        == {k: live.get(k) for k in ("url", "password")}
    )


def _quiet_sync_source_eligible(
    box, data, worker, live, *, audited=False, guarded_purge=None
):
    """True only for an exact, verified quiet-source manual sync matching this container."""
    binding = box._QUIET_SYNC_BINDING.get()
    quiet_source = workspace_service.quiet_history_source()
    ws_id = data.get("id")
    container_id = data.get("container")
    return (
        isinstance(ws_id, str)
        and bool(ws_id)
        and isinstance(container_id, str)
        and bool(container_id)
        and opencode_compat.major(data.get("opencode_version", "1.0.0")) == 2
        and not audited
        and guarded_purge is None
        and runtime_safeguard.current() is None
        and history_reader.current() is None
        and history_recovery.FENCE.get() is None
        and isinstance(binding, box._QuietSyncBinding)
        and binding.start_verified is True
        and container_id == binding.container
        and isinstance(quiet_source, workspace_service.HistorySource)
        and getattr(quiet_source, "exact", False) is True
        and getattr(quiet_source, "stopped_source", False) is True
        and workspace_service.LIFECYCLE_LOCK.get() is not None
        and getattr(quiet_source, "_lifecycle_lock", None)
        is workspace_service.LIFECYCLE_LOCK.get()
        and isinstance(getattr(quiet_source, "data", None), dict)
        and quiet_source.data.get("id") == ws_id
        and quiet_source.data.get("container") == container_id
        and quiet_source.data.get("home") == data.get("home")
        and quiet_source.data.get("opencode_version") == data.get("opencode_version")
        and isinstance(getattr(quiet_source, "child", None), box._SUBPROCESS_POPEN)
        and quiet_source.child.poll() is None
        and live is not None
        and live is getattr(quiet_source, "connection", None)
        and live.get("workspace") == ws_id
        and worker is not None
        and callable(getattr(worker, "db_session_hashes", None))
    )


def _eligible_db_hash(
    box,
    data,
    state,
    ident,
    archives,
    *,
    db_snapshot,
    inventory_by_sid,
    force_full=(),
    verified_archives=None,
):
    live = workspace_service.live_connection()
    reader = history_reader.current()
    worker = box._LIVE_EXPORT_WORKER.get()
    guarded_purge = box._GUARDED_PURGE_HISTORY.get()
    ordinary_quit_ok = (
        reader is None
        and guarded_purge is None
        and history_recovery.FENCE.get() is None
        and runtime_safeguard.current() is None
        and box._QUIET_SYNC_BINDING.get() is None
        and workspace_service.quiet_history_source() is None
        and worker is not None
        and live is not None
        and live.get("workspace") == data.get("id")
        and live is box._QUIT_EXPORT_CONNECTION.get()
    )
    recovery_ok = box._recovery_reader_eligible(
        data, reader, live, audited=False, guarded_purge=guarded_purge
    )
    quiet_sync_ok = box._quiet_sync_source_eligible(
        data, worker, live, audited=False, guarded_purge=guarded_purge
    )
    if (
        not (ordinary_quit_ok or recovery_ok or quiet_sync_ok)
        or opencode_compat.major(data.get("opencode_version", "1.0.0")) != 2
        or ident in force_full
        or not isinstance(db_snapshot, dict)
        or db_snapshot.get("ok") is not True
        or db_snapshot.get("available") is not True
    ):
        return False
    schema_sha256 = db_snapshot.get("schema_sha256")
    hashes = db_snapshot.get("hashes")
    ineligible = db_snapshot.get("ineligible")
    if (
        not box._valid_sha256(schema_sha256)
        or not isinstance(hashes, dict)
        or not isinstance(ineligible, (list, set, frozenset))
        or ident in ineligible
    ):
        return False
    live_db_sha = hashes.get(ident)
    if not box._valid_sha256(live_db_sha):
        return False
    cand = box._db_hash_candidate(state, ident, archives, inventory_by_sid)
    if cand is None:
        return False
    host_id, checkpoint, inv_sha, entry, target = cand
    if entry["sha256"] != live_db_sha:
        return False
    if entry["ctx"] != box._db_hash_context(
        data,
        ident,
        host_id,
        checkpoint,
        schema_sha256,
        inv_sha,
        interrupted=(entry.get("interrupted") is True),
    ):
        return False
    if verified_archives is not None:
        return bool(verified_archives.get(ident) is True)
    return box._archive_matches_checkpoint(target, checkpoint, entry["size"])


def _direct_host_archive_eligible(box, data):
    reader = history_reader.current()
    fence = history_recovery.FENCE.get()
    in_recovery = reader is not None or fence is not None
    if in_recovery:
        live = workspace_service.live_connection()
        if not box._recovery_reader_eligible(
            data,
            reader,
            live,
            audited=getattr(reader, "audited_host", None) is not None,
            guarded_purge=box._GUARDED_PURGE_HISTORY.get(),
        ):
            return False
    if (
        runtime_safeguard.current() is not None
        or box._GUARDED_PURGE_HISTORY.get() is not None
        or box.run is not box._DEFAULT_RUN
        or box._run_host_archive is not box._DEFAULT_RUN_HOST_ARCHIVE
        or box.guard_host_archive_children
        is not box._DEFAULT_GUARD_HOST_ARCHIVE_CHILDREN
        or box.verify_host_archive is not box._DEFAULT_VERIFY_HOST_ARCHIVE
    ):
        return False
    if __package__:
        from . import host_archive_service
    else:
        import host_archive_service
    return host_archive_service._can_pin_child()


def _select_quit_fastpath(
    box, data, worker, live, *, force_full_all, audited, guarded_purge
):
    """Select the highest verified V2 sync fast path without weakening integrity.

    Hierarchy:
    1. Future native server digest endpoint (capability hook; unused until
       upstream OpenCode ships a verified server-side digest contract).
    2. Pinned read-only SQLite ``db_session_hashes`` (ordinary clean Quit,
       verified quiet ``oc-box sync``, or non-audited post-stop ``history_recovery``).
    3. Checked HTTP ``export_digests`` (``if_not_match``).
    4. Full serial export.
    """
    reader = history_reader.current()
    use_digest = (
        opencode_compat.major(data.get("opencode_version", "1.0.0")) == 2
        and worker is not None
        and box.export_container_session is box._DEFAULT_EXPORT_CONTAINER_SESSION
        and not audited
        and reader is None
        and guarded_purge is None
        and history_recovery.FENCE.get() is None
        and runtime_safeguard.current() is None
    )
    ordinary_db_hash = (
        use_digest
        and not force_full_all
        and box.refresh_sessions is box._DEFAULT_REFRESH_SESSIONS
        and live is not None
        and live.get("workspace") == data.get("id")
        and live is box._QUIT_EXPORT_CONNECTION.get()
        and box._QUIET_SYNC_BINDING.get() is None
        and workspace_service.quiet_history_source() is None
        and callable(getattr(worker, "db_session_hashes", None))
    )
    quiet_sync_db_hash = (
        use_digest
        and not force_full_all
        and box.refresh_sessions is box._DEFAULT_REFRESH_SESSIONS
        and box._quiet_sync_source_eligible(
            data, worker, live, audited=audited, guarded_purge=guarded_purge
        )
    )
    recovery_db_hash = (
        not force_full_all
        and box.run is box._DEFAULT_RUN
        and box.refresh_sessions is box._DEFAULT_REFRESH_SESSIONS
        and box.export_container_session is box._DEFAULT_EXPORT_CONTAINER_SESSION
        and box._recovery_reader_eligible(
            data, reader, live, audited=audited, guarded_purge=guarded_purge
        )
    )
    if ordinary_db_hash or quiet_sync_db_hash:
        return "db-hashes", True, True
    if recovery_db_hash:
        return "db-hashes", worker is not None, True
    if use_digest:
        return "export-digests", True, False
    return "full", False, False

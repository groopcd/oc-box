"""Workspace history export, destination verification, and sync pass orchestration."""

import contextlib
import functools
import json
import re
import sys
import threading
import time
from pathlib import Path

if __package__:
    from . import (
        history_reader,
        history_recovery,
        history_sync_cache,
        lifecycle_output,
        opencode_compat,
        opencode_v2_io,
        runtime_safeguard,
        startup_output,
        workspace_control,
        workspace_service,
    )
else:
    import history_reader
    import history_recovery
    import history_sync_cache
    import lifecycle_output
    import opencode_compat
    import opencode_v2_io
    import runtime_safeguard
    import startup_output
    import workspace_control
    import workspace_service


@contextlib.contextmanager
def _acquired_host_archive_lock(box, *, deadline=None):
    """Acquire the host archive flock, mapping only lock-acquisition OSError."""
    if __package__:
        from . import live_history_sync
    else:
        import live_history_sync
    lock_kwargs = {"blocking": True}
    if deadline is not None:
        lock_kwargs["deadline"] = deadline
    cm = live_history_sync.host_archive_lock(box.state_root(), **lock_kwargs)
    try:
        acquired = cm.__enter__()
    except OSError:
        raise box.BoxError(
            "Cannot acquire host archive lock; history sync remains pending."
        ) from None
    if not acquired:
        cm.__exit__(None, None, None)
        if history_recovery.FENCE.get() is not None:
            raise history_recovery.RecoveryError("deadline")
        raise box.BoxError(
            "Cannot acquire host archive lock; history sync remains pending."
        )
    try:
        yield
    finally:
        cm.__exit__(None, None, None)


def _archive_host_session_direct(
    box,
    path,
    data,
    archived,
    *,
    replace,
    state=None,
    ident=None,
    report=None,
    target=None,
):
    """Archive one V2 session via sequential S_write + fresh S_read stdio servers.

    Returns ``True`` when handled directly and verified by ``_verify_host_projection``,
    or ``False`` only on pre-mutation capability ``unsupported`` / ``oversize`` so
    older native releases or large transcripts fall back cleanly to the CLI path.
    """
    if __package__:
        from . import host_archive_service
    else:
        import host_archive_service

    executable = box.host_command(data)[0]
    recovery_fenced = history_recovery.FENCE.get() is not None
    env = None if recovery_fenced else box.private_host_env(path, data)
    cwd = path.parent / "controller"
    archive_id = archived["info"]["id"]
    direct_limit = host_archive_service.direct_archive_limit()
    direct_cap = max(0, direct_limit - 8192)
    target_size = None
    if target is not None:
        try:
            target_size = Path(target).stat().st_size
            # Private archive JSON uses indent=2 (~1.3x compact wire JSON); allow
            # up to 1.5x before pre-rejecting and let _encode_import_body enforce
            # the exact compact direct_archive_limit() pre-mutation.
            if target_size > int(direct_cap * 1.5):
                return False
        except OSError:
            target_size = None
    direct_fn = host_archive_service.archive_session_direct
    use_dict_fastpath = (
        target_size is not None
        and getattr(direct_fn, "__module__", "") == host_archive_service.__name__
    )
    payload_bytes = None
    if use_dict_fastpath:
        payload_len = target_size if target_size is not None else 0
    else:
        payload_bytes = json.dumps(archived, separators=(",", ":")).encode("utf-8")
        payload_len = len(payload_bytes)
        if payload_len > direct_cap:
            del payload_bytes
            return False
    version = data.get("opencode_version")
    live_active = workspace_service.live_connection() is not None
    expected_version = version if live_active else None
    write_timeout = host_archive_service.scaled_archive_timeout(payload_len)
    deadline = time.monotonic() + write_timeout
    gate_kwargs = {}
    captured_gate_exc = [None]
    lock_deadline = None
    if recovery_fenced:
        rem = history_recovery.remaining()
        if rem is None or rem <= 0:
            raise history_recovery.RecoveryError("deadline")
        deadline = min(deadline, time.monotonic() + float(rem))
        lock_deadline = deadline

        @contextlib.contextmanager
        def _capturing_admit():
            try:
                with history_recovery.admit():
                    yield
            except (
                history_recovery.RecoveryError,
                workspace_control.ControlError,
            ) as exc:
                if captured_gate_exc[0] is None:
                    captured_gate_exc[0] = exc
                raise

        write_completed = [False]

        def _before_readback():
            write_completed[0] = True
            return box.private_host_env(path, data)

        gate_kwargs["gate"] = _capturing_admit
        gate_kwargs["before_readback"] = _before_readback
    else:
        write_completed = [False]
    with box._acquired_host_archive_lock(
        **({"deadline": lock_deadline} if lock_deadline is not None else {})
    ):
        if env is None:
            env = box.private_host_env(path, data)
        try:
            if use_dict_fastpath:
                readback = direct_fn(
                    executable,
                    env,
                    cwd,
                    archive_id,
                    payload_bytes=None,
                    archive_dict=archived,
                    replace=replace,
                    expected_version=expected_version,
                    fence_version=version,
                    deadline=deadline,
                    **gate_kwargs,
                )
            else:
                readback = direct_fn(
                    executable,
                    env,
                    cwd,
                    archive_id,
                    payload_bytes,
                    replace=replace,
                    expected_version=expected_version,
                    fence_version=version,
                    deadline=deadline,
                    **gate_kwargs,
                )
        except host_archive_service.DirectArchiveError as exc:
            if (
                exc.category in ("unsupported", "oversize")
                and not exc.mutated
                and not exc.history_destination_cleanup_failed
            ):
                return False
            if exc.mutated and state is not None and ident is not None:
                box._record_mutated_direct_archive_failure(
                    path, state, ident, archive_id, recovery_fenced=recovery_fenced
                )
            if recovery_fenced and not exc.history_destination_cleanup_failed:
                if captured_gate_exc[0] is not None:
                    raise captured_gate_exc[0] from None
                if exc.category == "deadline":
                    raise history_recovery.RecoveryError("deadline") from None
            if exc.category == "child-sessions":
                error = box.BoxError(
                    "Host archive has linked child sessions; refusing recursive replacement. "
                    "Container history and host conversations are retained."
                )
                error.history_host_children = True
            elif exc.category == "host-content":
                error = box.BoxError(
                    f"Host conversation {archived['info']['id']} has content the "
                    "workspace copy lacks; it was left as it is."
                )
                error.history_host_kept = True
            elif exc.category == "conflict":
                error = box.BoxError(
                    "Host archive verification failed; history sync remains pending."
                )
                error.history_host_exists = not exc.mutated
            else:
                error = box.BoxError(
                    "Host archive synchronization failed; history sync remains pending."
                )
            if exc.history_destination_cleanup_failed:
                error.history_destination_cleanup_failed = True
            if history_recovery.local_cleanup_unverified(exc):
                error.history_local_cleanup_failed = True
            raise error from None
        except BaseException as exc:
            if (
                (write_completed[0] or getattr(exc, "mutated", False))
                and state is not None
                and ident is not None
            ):
                box._record_mutated_direct_archive_failure(
                    path, state, ident, archive_id, recovery_fenced=recovery_fenced
                )
            raise
        finally:
            del payload_bytes
        if report is not None:
            report.phase = "host archive verification"
        try:
            box._verify_host_projection(path, archived, readback)
        except BaseException:
            if state is not None and ident is not None:
                box._record_mutated_direct_archive_failure(
                    path, state, ident, archive_id, recovery_fenced=recovery_fenced
                )
            raise
    return True


@contextlib.contextmanager
def _live_export_pass(box, data):
    """Hold one pass-local persistent container worker for live/recovery V2 sync_sessions."""
    live = workspace_service.live_connection()
    binding = box._QUIET_SYNC_BINDING.get()
    quiet_source = workspace_service.quiet_history_source()
    reader = history_reader.current()
    guarded_purge = box._GUARDED_PURGE_HISTORY.get()
    recovery_live = (
        reader is not None
        and box.run is box._DEFAULT_RUN
        and box._recovery_reader_eligible(
            data, reader, live, audited=False, guarded_purge=guarded_purge
        )
    )
    if not recovery_live and (
        live is None
        or live.get("workspace") != data.get("id")
        or opencode_compat.major(data.get("opencode_version", "1.0.0")) != 2
        or reader is not None
        or guarded_purge is not None
        or runtime_safeguard.current() is not None
        or history_recovery.FENCE.get() is not None
        or box.run is not box._DEFAULT_RUN
    ):
        yield
        return
    ordinary_live = (
        not recovery_live
        and workspace_service.live_worker_eligible(live)
        and binding is None
        and quiet_source is None
    )
    quiet_live = (
        not recovery_live
        and binding is not None
        and quiet_source is not None
        and quiet_source.exact
        and binding.start_verified
        and data.get("container") == binding.container
        and isinstance(quiet_source.child, box._SUBPROCESS_POPEN)
    )
    if not ordinary_live and not quiet_live and not recovery_live:
        yield
        return
    if __package__:
        from . import live_history_sync
    else:
        import live_history_sync

    if recovery_live:
        rem = float(reader.remaining())
        if rem <= 0:
            raise history_recovery.RecoveryError("deadline")
        command = reader.command(
            [
                "python3",
                "-I",
                "-S",
                "-B",
                "-c",
                live_history_sync.STDIN_BOOTSTRAP,
            ]
        )
        worker = live_history_sync.LiveExportWorker(
            {key: live[key] for key in ("url", "password")},
            box.container_project(data),
            data=data,
            command=command,
            command_env=command.environment,
            version=data.get("opencode_version"),
            worker_timeout=min(live_history_sync._MAX_WORKER_TIMEOUT, rem + 5.0),
            action_timeout=min(180.0, rem),
            startup_timeout=min(45.0, rem),
            gate=history_recovery.admit,
            spawn_options=getattr(command, "engine_spawn_options", None),
        )
    elif quiet_live:
        command = quiet_source.worker_command(data, live_history_sync.STDIN_BOOTSTRAP)
        worker = live_history_sync.LiveExportWorker(
            {key: live[key] for key in ("url", "password")},
            box.container_project(data),
            data=data,
            command=command,
            command_env=command.environment,
            version=data.get("opencode_version"),
        )
    else:
        worker = live_history_sync.LiveExportWorker(
            {key: live[key] for key in ("url", "password")},
            box.container_project(data),
            box=box,
            data=data,
            connection=live,
            version=data.get("opencode_version"),
        )
    token = box._LIVE_EXPORT_WORKER.set(worker)
    caught = None
    try:
        try:
            worker.start()
        except live_history_sync.LiveWorkerError as exc:
            if (
                recovery_live
                and not exc.history_source_cleanup_failed
                and float(reader.remaining()) <= 0
            ):
                raise history_recovery.RecoveryError("deadline") from None
            error = box.BoxError(
                opencode_v2_io.HISTORY_TRANSPORT
                if exc.category == "transport"
                else "OpenCode 2.x history worker timed out."
                if exc.category == "timeout"
                else "OpenCode 2.x history worker failed."
            )
            if exc.category in ("timeout", "transport"):
                error.history_source_read_failed = True
            if exc.history_source_cleanup_failed:
                error.history_source_cleanup_failed = True
            raise error from None
        yield
    except BaseException as exc:
        caught = exc
        raise
    finally:
        box._LIVE_EXPORT_WORKER.reset(token)
        try:
            worker.close()
        except BaseException as cleanup:
            if isinstance(cleanup, live_history_sync.LiveWorkerError):
                if caught is not None:
                    with contextlib.suppress(AttributeError, TypeError):
                        caught.history_source_cleanup_failed = True
                    if isinstance(caught, SystemExit) and caught.code in (None, 0):
                        caught.code = 1
                else:
                    cleanup_err = box.BoxError(
                        "OpenCode 2.x history worker cleanup could not be verified."
                    )
                    cleanup_err.history_source_cleanup_failed = True
                    raise cleanup_err from None
            else:
                if caught is not None:
                    with contextlib.suppress(AttributeError, TypeError):
                        caught.history_source_cleanup_failed = True
                    if isinstance(caught, SystemExit) and caught.code in (None, 0):
                        caught.code = 1
                with contextlib.suppress(AttributeError, TypeError):
                    cleanup.history_source_cleanup_failed = True
                if isinstance(cleanup, SystemExit) and cleanup.code in (None, 0):
                    cleanup.code = 1
                raise


def _verify_host_projection(box, path, archived, imported, *, guarded_purge=False):
    """Compare independent native readback without issuing a writer operation."""
    ident = archived["info"]["id"]
    box.validate_session_export(imported, ident)
    expected, actual = archived["info"], imported["info"]
    source_time = expected.get("time", {})
    idle = source_time.get("idle")
    # Native import preserves creation/archive/idle times, clips busy/viewed to
    # the idle boundary, and assigns a new updated time. Verify those semantics
    # rather than accepting stale metadata or demanding timestamp byte equality.
    expected_time = {
        "created": source_time.get("created"),
        "archived": source_time.get("archived"),
        "idle": idle,
        **{
            key: min(idle, source_time[key])
            if idle is not None and source_time.get(key) is not None
            else None
            for key in ("busy", "viewed")
        },
    }

    def fields(info, time, outcome):
        return {
            **{
                key: info.get(key)
                for key in ("title", "agent", "model", "cost", "tokens")
            },
            "time": time,
            "outcome": outcome,
        }

    def matches():
        expected_fields = fields(
            expected,
            expected_time,
            expected.get("outcome") if idle is not None else None,
        )
        actual_fields = fields(
            actual,
            {key: actual.get("time", {}).get(key) for key in expected_time},
            actual.get("outcome"),
        )
        expected_metadata, actual_metadata = (
            expected.get("metadata", {}),
            actual.get("metadata", {}),
        )
        if not guarded_purge:
            return (
                imported["messages"] == archived["messages"]
                and actual_metadata == expected_metadata
                and actual_fields == expected_fields
            )
        # Python's recursive equality accepts true == 1 and false == 0.
        # Commit to bounded, canonical JSON values instead, while still
        # allowing the native rebinding and timestamp normalization above.
        bridge = opencode_v2_io
        try:
            return (
                opencode_compat.native(imported)
                and bridge._purge_transcript_signature(ident, imported["messages"])
                == bridge._purge_transcript_signature(ident, archived["messages"])
                and bridge._purge_native_metadata({"metadata": actual_metadata})
                == bridge._purge_native_metadata({"metadata": expected_metadata})
                and bridge._purge_metadata_signature(actual_fields)
                == bridge._purge_metadata_signature(expected_fields)
            )
        except bridge.FixedError:
            return False

    if (
        opencode_compat.directory(imported) != str(path.parent / "controller")
        or any(key in actual for key in ("parentID", "permissions", "fork", "revert"))
        or not matches()
    ):
        error = box.BoxError(
            "Host archive verification failed; history sync remains pending."
        )
        error.history_host_mismatch = True
        raise error


def _overlap_journal_profile(data):
    return "ordinary-create-" + str(data.get("opencode_version", "unknown"))


def _require_resolved_history_write(box, path, data):
    """Even serial sync may not overwrite or skip an uncertain host operation."""
    if __package__:
        from . import history_write_intent
    else:
        import history_write_intent
    try:
        found = False
        for name in (
            history_write_intent.PENDING_NAME,
            history_write_intent.RECEIPT_NAME,
        ):
            try:
                path.with_name(name).lstat()
            except FileNotFoundError:
                continue
            found = True
        if not found:
            return
        with history_write_intent.Journal(
            path, data["id"], profile=_overlap_journal_profile(data)
        ) as journal:
            if journal.load() is not None:
                error = box.BoxError(
                    "A previous host history write is unresolved; independent destination "
                    "verification is required before syncing. Existing history was retained."
                )
                error.history_write_intent_unresolved = True
                raise error
    except (OSError, KeyError, history_write_intent.JournalError):
        error = box.BoxError(
            "Cannot verify the previous host history write; no archive was synchronized."
        )
        error.history_write_intent_unresolved = True
        raise error from None


def sync_sessions(box, path, data, *, announce=True):
    if box.is_standalone(data):
        raise box.BoxError(
            "Standalone workspaces keep conversations inside the container volume and do not sync to host OpenCode."
        )
    started = time.monotonic()
    source_mode = (
        "post-stop-reader"
        if history_reader.current() is not None
        else "private-endpoint"
        if workspace_service.live_connection() is not None
        else "standalone"
    )
    counts = dict.fromkeys(
        ("sessions", "exported", "unchanged", "updated", "pending", "interrupted"), 0
    )
    timings = {}
    report = history_recovery.REPORT.get()
    reason = None
    if report is not None:
        report.phase = None
    try:
        box._require_resolved_history_write(path, data)
        with (
            history_reader.export_pass(box, data),
            box._live_export_pass(data),
        ):
            populated = box._sync_sessions(
                path, data, started, source_mode, counts, timings=timings
            )
    except BaseException as exc:
        reason = box._history_failure_reason(exc)
        if report is not None and reason == "cleanup-unverified":
            # Remember this before outer lease/stop cleanup can raise its own
            # exception. Reporting must not change which exception wins.
            report.reason = reason
        raise
    else:
        if report is not None:
            report.populated = populated
            report.omitted_interrupted_assistants = bool(counts["interrupted"])
            # A later pass of the same command that succeeded holds nothing back.
            report.kept_host_copies = report.unchecked_host_copies = ()
            report.children_host_copies = ()
    finally:
        if report is not None:
            report.verified |= bool(counts["unchanged"] or counts["updated"])
            report.pending_sessions = counts["pending"]
            report.updated_sessions = counts["updated"]
            report.unchanged_sessions = counts["unchanged"]
        metrics = {key: min(count, 9999) for key, count in counts.items()}
        for key, value in timings.items():
            if type(value) is int and value >= 0:
                metrics[key] = min(value, 9999999)
        lifecycle_output.record(
            "history.pass",
            level="debug",
            stage=source_mode,
            reason=history_recovery.journal_reason(reason),
            outcome="success" if reason is None else "failure",
            duration_ms=int(max(0, min(time.monotonic() - started, 9999)) * 1000),
            metrics=metrics,
        )
    if report is None and populated and announce and not lifecycle_output.concise():
        box._announce_history_synced()


def _prefetch_small_exports(box, data, live, items):
    """Concurrently prefetch read-only checked exports for small missed sessions."""
    if len(items) < box._PREFETCH_MIN_SESSIONS:
        return {}
    if __package__:
        from . import live_history_sync
    else:
        import live_history_sync
    import concurrent.futures
    import contextvars
    import queue

    worker_count = min(box._PREFETCH_MAX_WORKERS, max(1, len(items) // 2))
    endpoint = {key: live[key] for key in ("url", "password")}
    directory = box.container_project(data)
    version = data.get("opencode_version")
    work_queue = queue.Queue()
    for entry in items:
        work_queue.put(entry)
    results = {}
    results_lock = threading.Lock()
    total_prefetched_bytes = [0]
    abort_event = threading.Event()

    def _run_worker():
        aux = live_history_sync.LiveExportWorker(
            endpoint,
            directory,
            box=box,
            data=data,
            connection=live,
            version=version,
            abort_event=abort_event,
        )
        try:
            aux.start()
        except Exception:
            # Propagate cleanup failure if aux.close() cannot verify retirement.
            aux.close()
            return
        try:
            while not abort_event.is_set():
                try:
                    ident, if_not_match = work_queue.get_nowait()
                except queue.Empty:
                    return
                try:
                    body, sha256, unchanged, interrupted = aux.export_checked(
                        ident,
                        wire=True,
                        if_not_match=if_not_match,
                        timeout=180,
                    )
                except live_history_sync.LiveWorkerError:
                    # Fall back to the primary worker on main thread so all
                    # pending/transport/retry semantics stay authoritative.
                    return
                if unchanged:
                    if if_not_match is None or sha256 != if_not_match:
                        return
                    outcome = ("unchanged", sha256, bool(interrupted))
                    with results_lock:
                        results[ident] = outcome
                else:
                    body_len = len(body) if isinstance(body, (bytes, bytearray)) else 0
                    if body_len <= 0 or body_len > box._PREFETCH_MAX_ARCHIVE_BYTES:
                        continue
                    with results_lock:
                        if (
                            total_prefetched_bytes[0] + body_len
                            > box._PREFETCH_MAX_TOTAL_BYTES
                        ):
                            return
                        total_prefetched_bytes[0] += body_len
                    try:
                        decoded = json.loads(body)
                        if not isinstance(decoded, dict) or set(decoded) != {"data"}:
                            return
                        exported = decoded["data"]
                        box.validate_session_export(exported, ident)
                        if opencode_compat.directory(exported) != directory:
                            return
                    except Exception:
                        return
                    outcome = ("exported", exported, sha256, bool(interrupted))
                    with results_lock:
                        results[ident] = outcome
        finally:
            aux.close()

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=worker_count, thread_name_prefix="oc-box-export-prefetch"
    ) as pool:
        cleanup_err = None
        try:
            futs = [
                pool.submit(contextvars.copy_context().run, _run_worker)
                for _ in range(worker_count)
            ]
            for fut in futs:
                try:
                    fut.result()
                except live_history_sync.LiveWorkerError as exc:
                    if exc.history_source_cleanup_failed and cleanup_err is None:
                        cleanup_err = exc
        except BaseException:
            abort_event.set()
            raise
        if cleanup_err is not None:
            error = box.BoxError(
                "OpenCode 2.x history worker cleanup could not be verified."
            )
            error.history_source_cleanup_failed = True
            raise error from None
    return results


def _parse_db_snapshot(box, raw_snapshot, state, eligible_stamp):
    if (
        isinstance(raw_snapshot, dict)
        and raw_snapshot.get("ok") is True
        and raw_snapshot.get("available") is True
        and raw_snapshot.get("disk_unchanged") is True
        and eligible_stamp is not None
        and raw_snapshot.get("disk_state_sha256") == eligible_stamp["disk_state_sha256"]
    ):
        inelig = eligible_stamp["ineligible"]
        db_hashes_map = state.get("db_hashes") or {}
        rebuilt = {
            sid: db_hashes_map[sid]["sha256"]
            for sid in state.get("sessions", [])
            if sid not in inelig
            and isinstance(db_hashes_map.get(sid), dict)
            and box._valid_sha256(db_hashes_map[sid].get("sha256"))
        }
        return (
            {
                "ok": True,
                "available": True,
                "schema_sha256": eligible_stamp["schema_sha256"],
                "hashes": rebuilt,
                "ineligible": inelig,
                "disk_state_sha256": eligible_stamp["disk_state_sha256"],
            },
            inelig,
            None,
        )
    if (
        isinstance(raw_snapshot, dict)
        and raw_snapshot.get("ok") is True
        and raw_snapshot.get("available") is True
        and box._valid_sha256(raw_snapshot.get("schema_sha256"))
        and isinstance(raw_snapshot.get("hashes"), dict)
        and isinstance(raw_snapshot.get("ineligible"), list)
    ):
        inelig = frozenset(raw_snapshot["ineligible"])
        disk_sha = raw_snapshot.get("disk_state_sha256")
        return (
            {
                "ok": True,
                "available": True,
                "schema_sha256": raw_snapshot["schema_sha256"],
                "hashes": raw_snapshot["hashes"],
                "ineligible": inelig,
                **(
                    {"disk_state_sha256": disk_sha}
                    if box._valid_sha256(disk_sha)
                    else {}
                ),
            },
            inelig,
            None,
        )
    if __package__:
        from . import live_history_sync
    else:
        import live_history_sync
    reason = raw_snapshot.get("reason") if isinstance(raw_snapshot, dict) else None
    if (
        not isinstance(reason, str)
        or reason not in live_history_sync.DB_HASH_UNAVAILABLE_REASONS
    ):
        reason = "unavailable"
    return None, frozenset(), reason


def _call_db_hashes(
    box, data, live, worker, disk_state_hint, *, audited, guarded_purge
):
    if __package__:
        from . import live_history_sync
    else:
        import live_history_sync

    def _invoke_db_hashes(target_worker, *, timeout):
        if (
            disk_state_hint is not None
            and isinstance(target_worker, live_history_sync.LiveExportWorker)
            and getattr(
                getattr(target_worker, "db_session_hashes", None),
                "__func__",
                None,
            )
            is live_history_sync.LiveExportWorker.db_session_hashes
        ):
            return target_worker.db_session_hashes(
                timeout=timeout,
                if_unchanged_disk_state=disk_state_hint,
            )
        return target_worker.db_session_hashes(timeout=timeout)

    if worker is None:
        reader = history_reader.current()
        if not box._recovery_reader_eligible(
            data, reader, live, audited=audited, guarded_purge=guarded_purge
        ):
            return None
        rem = float(reader.remaining())
        if rem <= 0:
            raise history_recovery.RecoveryError("deadline")
        reader_timeout = min(60.0, rem)
        call_deadline = time.monotonic() + reader_timeout
        cmd = reader.command(
            [
                "python3",
                "-I",
                "-S",
                "-B",
                "-c",
                live_history_sync.STDIN_BOOTSTRAP,
            ]
        )
        reader_worker = live_history_sync.LiveExportWorker(
            {key: live[key] for key in ("url", "password")},
            box.container_project(data),
            data=data,
            command=cmd,
            command_env=cmd.environment,
            version=data.get("opencode_version"),
            worker_timeout=min(120.0, reader_timeout + 5.0),
            action_timeout=reader_timeout,
            startup_timeout=min(30.0, reader_timeout),
            gate=history_recovery.admit,
            spawn_options=getattr(cmd, "engine_spawn_options", None),
        )
        active_exc = None
        try:
            reader_worker.start()
            left = min(call_deadline - time.monotonic(), float(reader.remaining()))
            if left <= 0:
                raise history_recovery.RecoveryError("deadline")
            result = _invoke_db_hashes(reader_worker, timeout=left)
            if float(reader.remaining()) <= 0:
                raise history_recovery.RecoveryError("deadline")
            return result
        except live_history_sync.LiveWorkerError as exc:
            if exc.history_source_cleanup_failed:
                error = box.BoxError(
                    "OpenCode 2.x history worker cleanup could not be verified."
                )
                error.history_source_cleanup_failed = True
                active_exc = error
                raise error from None
            if float(reader.remaining()) <= 0:
                err = history_recovery.RecoveryError("deadline")
                active_exc = err
                raise err from None
            return None
        except BaseException as exc:
            active_exc = exc
            raise
        finally:
            try:
                reader_worker.close()
            except live_history_sync.LiveWorkerError as exc:
                if exc.history_source_cleanup_failed:
                    if active_exc is not None:
                        with contextlib.suppress(AttributeError, TypeError):
                            active_exc.history_source_cleanup_failed = True
                    else:
                        error = box.BoxError(
                            "OpenCode 2.x history worker cleanup could not be verified."
                        )
                        error.history_source_cleanup_failed = True
                        raise error from None
    reader = history_reader.current()
    if worker is not None and reader is not None:
        if not box._recovery_reader_eligible(
            data, reader, live, audited=audited, guarded_purge=guarded_purge
        ):
            return None
        rem = float(reader.remaining())
        if rem <= 0:
            raise history_recovery.RecoveryError("deadline")
        try:
            raw_snapshot = _invoke_db_hashes(worker, timeout=min(60.0, rem))
        except live_history_sync.LiveWorkerError as exc:
            if not exc.history_source_cleanup_failed and float(reader.remaining()) <= 0:
                raise history_recovery.RecoveryError("deadline") from None
            text = (
                opencode_v2_io.HISTORY_TRANSPORT
                if exc.category == "transport"
                else "OpenCode 2.x history worker timed out."
                if exc.category == "timeout"
                else "OpenCode 2.x history worker failed."
            )
            error = box.BoxError(text)
            if exc.category in ("timeout", "transport"):
                error.history_source_read_failed = True
            if exc.history_source_cleanup_failed:
                error.history_source_cleanup_failed = True
            raise error from None
        if float(reader.remaining()) <= 0:
            raise history_recovery.RecoveryError("deadline")
        if getattr(worker, "_failed", False) is True:
            raise box.BoxError("OpenCode 2.x history worker failed.")
        return raw_snapshot
    for attempt in range(2):
        try:
            raw_snapshot = _invoke_db_hashes(worker, timeout=60.0)
        except live_history_sync.LiveWorkerError as exc:
            text = (
                opencode_v2_io.HISTORY_TRANSPORT
                if exc.category == "transport"
                else "OpenCode 2.x history worker timed out."
                if exc.category == "timeout"
                else "OpenCode 2.x history worker failed."
            )
            error = box.BoxError(text)
            if exc.category in ("timeout", "transport"):
                error.history_source_read_failed = True
            if exc.history_source_cleanup_failed:
                error.history_source_cleanup_failed = True
            raise error from None
        if getattr(worker, "_failed", False) is True:
            raise box.BoxError("OpenCode 2.x history worker failed.")
        if (
            attempt == 0
            and isinstance(raw_snapshot, dict)
            and raw_snapshot.get("ok") is True
            and raw_snapshot.get("available") is False
            and raw_snapshot.get("reason") in ("pre-mid-mismatch", "mid-post-mismatch")
        ):
            time.sleep(0.2)
            continue
        return raw_snapshot


def _host_unchecked(box, ident):
    error = box.BoxError(
        f"Could not check the conversation {ident} on the host; it was left as it "
        "is and history sync remains pending."
    )
    error.history_host_unchecked = True
    return error


def _check_host_copy(box, path, data, archived, target, *, recorded=False):
    """Refuse to replace a host conversation holding something of its own.

    With a verified record, that is a message oc-box did not write, so one
    removed in the workspace still goes. Without a record, the copy must also
    carry oc-box's title and hold nothing the new one lacks. Returns False when
    the host has no such conversation.
    """
    ident = archived["info"]["id"]
    native = opencode_compat.native(archived)
    try:
        if native:
            found = box._run_host_archive(
                path,
                data,
                "api",
                "get",
                "/api/session/" + ident,
                private=True,
                missing_ok=True,
            )
            if found.returncode:
                if opencode_compat.session_missing(found):
                    return False
                raise box.BoxError("lookup failed")
        options = {"private": True}
        with contextlib.suppress(OSError):
            size = target.stat().st_size
            if size > 16 * 1024 * 1024:
                if __package__:
                    from . import host_archive_service
                else:
                    import host_archive_service

                options["timeout"] = host_archive_service.scaled_archive_timeout(size)
        result = box._run_host_archive(
            path, data, "--pure", "export", ident, missing_ok=not native, **options
        )
        if not native and result.returncode:
            if opencode_compat.legacy_session_missing(result, ident):
                return False
            raise box.BoxError("lookup failed")
        copy = json.loads(result.stdout)
        box.validate_session_export(copy, ident)

        def message_ids(export):
            return {
                (message if native else message["info"])["id"]
                for message in export["messages"]
            }

        if recorded:
            replaceable = not opencode_compat.written_on_host(
                copy["messages"], ident, native=native
            )
        else:
            replaceable = copy["info"].get("title", "").startswith("[oc-box ") and (
                message_ids(copy) <= message_ids(archived)
            )
    # Not plain ValueError: recovery, ownership and writer refusals are subclasses
    # of it and must stop the whole sync.
    except (
        box.BoxError,
        AttributeError,
        KeyError,
        TypeError,
        json.JSONDecodeError,
        UnicodeError,
        RecursionError,
    ) as exc:
        if (
            history_recovery.local_cleanup_unverified(exc)
            or getattr(exc, "history_destination_cleanup_failed", False)
            or getattr(exc, "history_budget_expired", False)
        ):
            raise
        raise _host_unchecked(box, ident) from None
    if not replaceable:
        error = box.BoxError(
            f"Host conversation {ident} has content the workspace copy lacks; "
            "it was left as it is."
        )
        error.history_host_kept = True
        raise error
    return True


def delete_host_copies(box, path, data):
    """Delete a purged workspace's host copies, and only what is oc-box's own.

    A copy with messages written on the host, or with child conversations, is
    kept and named. Each is looked at just before it is deleted; one that cannot
    be checked stops purge, which then keeps the workspace.
    """
    recorded = box.session_state(path)
    native = opencode_compat.major(data.get("opencode_version", "1.0.0")) == 2
    copies = recorded.get("host_sessions", {})
    if not all(box.valid_session_id(ident) for ident in copies.values()):
        raise box.BoxError("Invalid stored session ID.")
    unverified, written, parents, missing = [], [], [], []
    for source, ident in copies.items():
        # A claim without a verified record may name a conversation that
        # oc-box did not write.
        if source not in recorded.get("synced", {}):
            unverified.append(ident)
            continue
        # With a record, only the copy's ID and format are compared.
        info = {"id": ident, **({"location": {}} if native else {})}
        try:
            if not _check_host_copy(
                box,
                path,
                data,
                {"info": info, "messages": []},
                path.parent / "history" / (ident + ".json"),
                recorded=True,
            ):
                missing.append(ident)
                continue
            box.guard_host_archive_children(path, data, ident)
        except box.BoxError as exc:
            if getattr(exc, "history_host_kept", False):
                written.append(ident)
            elif getattr(exc, "history_host_children", False):
                parents.append(ident)
            elif getattr(exc, "history_host_unchecked", False):
                raise box.BoxError(
                    f"Could not check the host conversation {ident}, so purge stopped "
                    "and kept the workspace. Run purge again, or delete that "
                    "conversation on the host first."
                ) from None
            else:
                raise
            continue
        box.run(
            box.host_command(data, "--pure", "session", "delete", ident),
            env=box.private_host_env(path, data),
            cwd=path.parent / "controller",
            timeout=60,
        )
    export = "opencode session export" if native else "opencode export"
    delete = "Delete them with `opencode session delete ID` if you do not want them."
    kept = "Kept on the host because "
    for idents, what, advice in (
        (unverified, kept + "oc-box never verified writing them", delete),
        (
            written,
            kept + "they hold messages written there",
            f"Save them with `{export} ID > ID.json` if needed, then delete them with "
            "`opencode session delete ID`.",
        ),
        (
            parents,
            kept + "deleting them would delete their child conversations",
            delete,
        ),
        (missing, "Not deleted on the host, being gone or unreadable there", delete),
    ):
        if idents:
            startup_output.line(
                f"oc-box: {what}: {', '.join(idents)}. {advice}",
                file=sys.stderr,
                flush=True,
            )


def _archive_to_host(
    box,
    path,
    data,
    archived,
    target,
    ident,
    state,
    report,
    *,
    replace,
    audited,
    guarded_purge,
    recovery_fenced,
):
    if report is not None:
        report.phase = "host archive replacement"
    native = opencode_compat.native(archived)
    # Guarded purge has its own, stricter proof of the copy it replaces.
    check = guarded_purge is None
    recorded = ident in (state or {}).get("synced", {})
    # A 1.x import never refuses: it appends to an existing conversation. So that
    # one is looked up before the first write, and then replaced whole. A 2.x
    # copy with a record is looked at where it is deleted.
    read_back = False
    if check and (replace or not native) and not (native and recorded):
        found = _check_host_copy(
            box, path, data, archived, target, recorded=recorded
        )
        if not native:
            # 1.x calls any failed export "not found". So only a copy that was
            # read is deleted, and a write over an "absent" one is read back.
            replace, read_back = found, not found
    direct_handled = False
    if (
        native
        and guarded_purge is None
        and not audited
        and box._direct_host_archive_eligible(data)
    ):
        write = functools.partial(
            box._archive_host_session_direct,
            path,
            data,
            archived,
            state=state,
            ident=ident,
            report=report,
            target=target,
        )
        try:
            direct_handled = write(replace=replace)
        except box.BoxError as exc:
            # A refused create changed nothing: look at what is there, once.
            if (
                replace
                or not check
                or not getattr(exc, "history_host_exists", False)
                or getattr(exc, "history_destination_cleanup_failed", False)
                or history_recovery.local_cleanup_unverified(exc)
                or not _check_host_copy(box, path, data, archived, target)
            ):
                raise
            replace = True
            direct_handled = write(replace=True)
    if not direct_handled:
        fallback_timeout = 60
        if not audited and guarded_purge is None:
            try:
                target_size = target.stat().st_size
            except OSError:
                target_size = 0
            if target_size > 16 * 1024 * 1024:
                if __package__:
                    from . import host_archive_service
                else:
                    import host_archive_service

                fallback_timeout = host_archive_service.scaled_archive_timeout(
                    target_size
                )
        serialize_fallback = (
            opencode_compat.native(archived)
            and guarded_purge is None
            and not audited
            and runtime_safeguard.current() is None
            and box.run is box._DEFAULT_RUN
            and box._run_host_archive is box._DEFAULT_RUN_HOST_ARCHIVE
        )
        fallback_lock_deadline = None
        if serialize_fallback and recovery_fenced:
            rem = history_recovery.remaining()
            if rem is None or rem <= 0:
                raise history_recovery.RecoveryError("deadline")
            fallback_lock_deadline = time.monotonic() + float(rem)
        fallback_lock = (
            box._acquired_host_archive_lock(
                **(
                    {"deadline": fallback_lock_deadline}
                    if fallback_lock_deadline is not None
                    else {}
                )
            )
            if serialize_fallback
            else contextlib.nullcontext()
        )
        with fallback_lock:

            def write(replace):
                if replace:
                    if guarded_purge is not None:
                        guarded_purge.attest_delete(ident, archived["info"]["id"])
                    else:
                        box.guard_host_archive_children(
                            path, data, archived["info"]["id"]
                        )
                        # 1.x was looked up above, before choosing to replace.
                        if recorded and native:
                            _check_host_copy(
                                box, path, data, archived, target, recorded=True
                            )
                    # Mainline import appends new messages but does not update
                    # existing parts or metadata. Replace only this namespaced copy.
                    box._run_host_archive(
                        path,
                        data,
                        "--pure",
                        "session",
                        "delete",
                        archived["info"]["id"],
                        check=False,
                        **({"private": True} if guarded_purge is not None else {}),
                    )
                box._run_host_archive(
                    path,
                    data,
                    "--pure",
                    "import",
                    str(target),
                    **({"private": True} if guarded_purge is not None else {}),
                    **({"timeout": fallback_timeout} if fallback_timeout != 60 else {}),
                )
                if opencode_compat.native(archived):
                    if report is not None:
                        report.phase = "host archive verification"
                    if fallback_timeout != 60:
                        box.verify_host_archive(
                            path, data, archived, timeout=fallback_timeout
                        )
                    else:
                        box.verify_host_archive(path, data, archived)

            try:
                write(replace)
            except box.BoxError as exc:
                # CLI import leaves an existing conversation as it is.
                if (
                    replace
                    or not check
                    or not getattr(exc, "history_host_mismatch", False)
                    or not _check_host_copy(box, path, data, archived, target)
                ):
                    raise
                write(True)
            if read_back and not _check_host_copy(box, path, data, archived, target):
                raise _host_unchecked(box, archived["info"]["id"])


def _sync_sessions(box, path, data, started, source_mode, counts, *, timings=None):
    report = history_recovery.REPORT.get()
    if report is not None:
        report.phase = "source inventory"
    detailed = not lifecycle_output.concise()
    phase = time.monotonic()
    guarded_purge = box._GUARDED_PURGE_HISTORY.get()
    audited = getattr(history_reader.current(), "audited_host", None) is not None
    recovery_fenced = history_recovery.FENCE.get() is not None
    worker = box._LIVE_EXPORT_WORKER.get()
    live = workspace_service.live_connection()
    raw_force_full = box._QUIT_FORCE_FULL_SESSIONS.get()
    force_full_all = raw_force_full is box._QUIT_FORCE_ALL
    raw_force_reimport = box._QUIT_FORCE_REIMPORT_SESSIONS.get()
    force_reimport = (
        frozenset(sid for sid in raw_force_reimport if box.valid_session_id(sid))
        if isinstance(raw_force_reimport, (set, frozenset, list, tuple))
        else frozenset()
    )
    force_full = (
        frozenset(raw_force_full)
        if isinstance(raw_force_full, (set, frozenset, list, tuple))
        else frozenset()
    ) | force_reimport
    fastpath_mode, use_digest_fastpath, use_db_hash_fastpath = (
        box._select_quit_fastpath(
            data,
            worker,
            live,
            force_full_all=force_full_all,
            audited=audited,
            guarded_purge=guarded_purge,
        )
    )
    inventory_seconds = 0.0
    db_hash_seconds = 0.0
    archive_check_seconds = 0.0
    export_seconds = 0.0
    source_seconds = 0.0
    archive_seconds = 0.0
    destination_seconds = 0.0
    db_fastpath_hits = 0
    pass_pending_reasons = {}

    def _record_timings():
        if isinstance(timings, dict):
            timings["inventory_ms"] = int(max(0.0, inventory_seconds) * 1000)
            timings["db_hash_ms"] = int(max(0.0, db_hash_seconds) * 1000)
            timings["archive_check_ms"] = int(max(0.0, archive_check_seconds) * 1000)
            timings["export_ms"] = int(max(0.0, export_seconds) * 1000)
            timings["archive_ms"] = int(max(0.0, archive_seconds) * 1000)
            timings["destination_ms"] = int(max(0.0, destination_seconds) * 1000)
            timings["db_fastpath_hits"] = min(max(0, int(db_fastpath_hits)), 9999)
            for p_reason, p_count in pass_pending_reasons.items():
                if p_reason in opencode_v2_io.PENDING_REASONS and p_count > 0:
                    metric_key = "pending_" + p_reason.replace("-", "_")
                    timings[metric_key] = min(max(0, int(p_count)), 9999)

    try:
        inventory_items = [] if use_db_hash_fastpath else None
        state = (
            guarded_purge.inventory(path, data)
            if guarded_purge is not None
            else box.refresh_sessions(path, data, _inventory_out=inventory_items)
            if inventory_items is not None
            else box.refresh_sessions(path, data)
        )
        inventory_by_sid = (
            {
                item["id"]: box._inventory_item_sha256(item)
                for item in inventory_items
                if isinstance(item, dict) and box.valid_session_id(item.get("id"))
            }
            if inventory_items is not None
            else None
        )
        inventory_seconds = time.monotonic() - phase
        counts["sessions"] = len(state.get("sessions", []))
        moved = frozenset(state.get("elsewhere", ()))
        archives = path.parent / "history"
        archives.mkdir(exist_ok=True, mode=0o700)
        pending = []
        kept_hosts = []
        foreign_hosts = []
        unchecked_hosts = []
        oversized = []

        @contextlib.contextmanager
        def publish_archive():
            if audited:
                box.private_host_env(path, data)
            with history_recovery.admit():
                yield

        pending_reasons = (
            {}
            if detailed
            and report is not None
            and report.manual
            and not report.recovery_attempted
            else None
        )
        digests_seeded = False
        db_snapshot = None
        db_ineligible = frozenset()
        db_fastpath_reason = None
        verified_archives = {}
        verified_archive_keys = {}
        if use_db_hash_fastpath and state.get("sessions"):
            candidates = {}
            archive_jobs = {}
            export_digests_map = state.get("export_digests")
            synced_map = state.get("synced", {})
            host_sessions_map = state.get("host_sessions", {})
            for sid in state.get("sessions", []):
                if not box.valid_session_id(sid):
                    continue
                if sid not in force_full:
                    cand = box._db_hash_candidate(
                        state, sid, archives, inventory_by_sid
                    )
                    if cand is not None:
                        candidates[sid] = cand
                        archive_jobs.setdefault(
                            (cand[4], cand[1], cand[3]["size"]), None
                        )
                if sid not in force_reimport and isinstance(export_digests_map, dict):
                    ed_entry = export_digests_map.get(sid)
                    checkpoint = synced_map.get(sid)
                    host_id = host_sessions_map.get(sid)
                    if (
                        isinstance(ed_entry, dict)
                        and box._valid_sha256(checkpoint)
                        and box.valid_session_id(host_id)
                        and box._valid_sha256(ed_entry.get("sha256"))
                        and type(ed_entry.get("size")) is int
                        and ed_entry["size"] > 0
                        and ed_entry.get("ctx")
                        == box._export_digest_context(data, sid, host_id, checkpoint)
                    ):
                        archive_jobs.setdefault(
                            (
                                archives / (host_id + ".json"),
                                checkpoint,
                                ed_entry["size"],
                            ),
                            None,
                        )
            eligible_stamp = (
                box._eligible_db_snapshot_stamp(
                    data, state, list(state.get("sessions", []))
                )
                if not audited and guarded_purge is None
                else None
            )
            disk_state_hint = (
                eligible_stamp["disk_state_sha256"]
                if eligible_stamp is not None
                else None
            )
            db_phase = time.monotonic()
            if report is not None:
                report.phase = "source export"

            if archive_jobs:
                arch_started = time.monotonic()
                with history_sync_cache.archive_checks(
                    archive_jobs, box._archive_matches_checkpoint
                ) as futures:
                    db_started = time.monotonic()
                    raw_snapshot = _call_db_hashes(
                        box,
                        data,
                        live,
                        worker,
                        disk_state_hint,
                        audited=audited,
                        guarded_purge=guarded_purge,
                    )
                    db_hash_seconds = time.monotonic() - db_started
                    db_snapshot, db_ineligible, db_fastpath_reason = _parse_db_snapshot(
                        box, raw_snapshot, state, eligible_stamp
                    )
                    if db_snapshot is not None or use_digest_fastpath:
                        verified_archive_keys, archive_check_seconds = (
                            history_sync_cache.archive_check_results(
                                futures, arch_started
                            )
                        )
                    for sid, cand in candidates.items():
                        verified_archives[sid] = bool(
                            verified_archive_keys.get(
                                (cand[4], cand[1], cand[3]["size"]), False
                            )
                        )
            else:
                db_started = time.monotonic()
                raw_snapshot = _call_db_hashes(
                    box,
                    data,
                    live,
                    worker,
                    disk_state_hint,
                    audited=audited,
                    guarded_purge=guarded_purge,
                )
                db_hash_seconds = time.monotonic() - db_started
                db_snapshot, db_ineligible, db_fastpath_reason = _parse_db_snapshot(
                    box, raw_snapshot, state, eligible_stamp
                )
            source_seconds += time.monotonic() - db_phase
        elif use_digest_fastpath and state.get("sessions"):
            archive_jobs = {}
            export_digests_map = state.get("export_digests")
            synced_map = state.get("synced", {})
            host_sessions_map = state.get("host_sessions", {})
            if isinstance(export_digests_map, dict):
                for sid in state.get("sessions", []):
                    if not box.valid_session_id(sid) or sid in force_reimport:
                        continue
                    ed_entry = export_digests_map.get(sid)
                    checkpoint = synced_map.get(sid)
                    host_id = host_sessions_map.get(sid)
                    if (
                        isinstance(ed_entry, dict)
                        and box._valid_sha256(checkpoint)
                        and box.valid_session_id(host_id)
                        and box._valid_sha256(ed_entry.get("sha256"))
                        and type(ed_entry.get("size")) is int
                        and ed_entry["size"] > 0
                        and ed_entry.get("ctx")
                        == box._export_digest_context(data, sid, host_id, checkpoint)
                    ):
                        archive_jobs.setdefault(
                            (
                                archives / (host_id + ".json"),
                                checkpoint,
                                ed_entry["size"],
                            ),
                            None,
                        )
            if archive_jobs:
                if report is not None:
                    report.phase = "source export"
                arch_started = time.monotonic()
                with history_sync_cache.archive_checks(
                    archive_jobs, box._archive_matches_checkpoint
                ) as futures:
                    verified_archive_keys, archive_check_seconds = (
                        history_sync_cache.archive_check_results(futures, arch_started)
                    )
                source_seconds += time.monotonic() - arch_started

        def _update_db_hash(sid, host_id, checkpoint, target, *, interrupted, updated):
            nonlocal digests_seeded
            if (
                db_snapshot is not None
                and not audited
                and guarded_purge is None
                and sid not in db_ineligible
                and sid in db_snapshot["hashes"]
                and inventory_by_sid is not None
                and sid in inventory_by_sid
            ):
                db_entry = box._db_hash_entry(
                    data,
                    sid,
                    host_id,
                    checkpoint,
                    db_snapshot["hashes"][sid],
                    db_snapshot["schema_sha256"],
                    inventory_by_sid[sid],
                    target,
                    interrupted=bool(interrupted),
                )
                if db_entry is not None:
                    existing_db = state.get("db_hashes")
                    existing_entry = (
                        existing_db.get(sid) if isinstance(existing_db, dict) else None
                    )
                    if (
                        not box._valid_db_hash_entry(existing_entry)
                        or existing_entry != db_entry
                    ):
                        if not isinstance(existing_db, dict):
                            state["db_hashes"] = {}
                        state["db_hashes"][sid] = db_entry
                        digests_seeded = True
                    return
            if updated or interrupted or (db_snapshot is not None):
                existing_db = state.get("db_hashes")
                if isinstance(existing_db, dict) and sid in existing_db:
                    existing_db.pop(sid, None)
                    digests_seeded = True

        prefetched_exports = {}
        if (
            fastpath_mode in ("db-hashes", "export-digests")
            and worker is not None
            and not getattr(worker, "_local", False)
            and getattr(worker, "_box", None) is not None
            and live is not None
            and live.get("workspace") == data.get("id")
            and guarded_purge is None
            and not audited
            and history_reader.current() is None
            and history_recovery.FENCE.get() is None
            and box._QUIET_SYNC_BINDING.get() is None
            and workspace_service.quiet_history_source() is None
            and runtime_safeguard.current() is None
            and box.run is box._DEFAULT_RUN
            and box.export_container_session is box._DEFAULT_EXPORT_CONTAINER_SESSION
            and state.get("sessions")
        ):
            small_missed = []
            ed_map = state.get("export_digests")
            host_map = state.get("host_sessions", {})
            for sid in state.get("sessions", []):
                # Moved conversations are exported one at a time, below.
                if not box.valid_session_id(sid) or sid in moved:
                    continue
                if db_snapshot is not None and box._eligible_db_hash(
                    data,
                    state,
                    sid,
                    archives,
                    db_snapshot=db_snapshot,
                    inventory_by_sid=inventory_by_sid,
                    force_full=force_full,
                    verified_archives=verified_archives,
                ):
                    continue
                known_size = None
                if isinstance(ed_map, dict) and isinstance(ed_map.get(sid), dict):
                    sz = ed_map[sid].get("size")
                    if type(sz) is int and sz > 0:
                        known_size = sz
                if known_size is None:
                    hid = host_map.get(sid)
                    if box.valid_session_id(hid):
                        with contextlib.suppress(OSError):
                            known_size = (archives / (hid + ".json")).stat().st_size
                if (
                    known_size is not None
                    and known_size <= box._PREFETCH_MAX_ARCHIVE_BYTES
                ):
                    inm = (
                        None
                        if sid in force_reimport
                        else box._eligible_export_digest(
                            data,
                            state,
                            sid,
                            archives,
                            verified_archives=verified_archives,
                            verified_archive_keys=verified_archive_keys,
                        )
                    )
                    small_missed.append((sid, inm))
            if len(small_missed) >= box._PREFETCH_MIN_SESSIONS:
                pf_started = time.monotonic()
                prefetched_exports = box._prefetch_small_exports(
                    data, live, small_missed
                )
                pf_elapsed = time.monotonic() - pf_started
                export_seconds += pf_elapsed
                source_seconds += pf_elapsed

        for ident in state.get("sessions", []):
            if not box.valid_session_id(ident):
                raise box.BoxError("Invalid stored session ID")
            if db_snapshot is not None and box._eligible_db_hash(
                data,
                state,
                ident,
                archives,
                db_snapshot=db_snapshot,
                inventory_by_sid=inventory_by_sid,
                force_full=force_full,
                verified_archives=verified_archives,
            ):
                db_fastpath_hits += 1
                if (state.get("db_hashes") or {}).get(ident, {}).get(
                    "interrupted"
                ) is True:
                    counts["interrupted"] += 1
                counts["unchanged"] += 1
                continue
            phase = time.monotonic()
            if report is not None:
                report.phase = "source export"
            digest_out = {} if use_digest_fastpath else None
            prefetched = prefetched_exports.pop(ident, None)
            if prefetched is not None:
                if prefetched[0] == "unchanged":
                    digest_out["unchanged"] = True
                    digest_out["sha256"] = prefetched[1]
                    digest_out["interrupted"] = prefetched[2]
                    exported = None
                else:
                    exported = prefetched[1]
                    if box._valid_sha256(prefetched[2]):
                        digest_out["sha256"] = prefetched[2]
            else:
                if_not_match = (
                    box._eligible_export_digest(
                        data,
                        state,
                        ident,
                        archives,
                        verified_archives=verified_archives,
                        verified_archive_keys=verified_archive_keys,
                    )
                    if use_digest_fastpath and ident not in force_reimport
                    else None
                )
                elsewhere = {"moved": True} if ident in moved else {}
                try:
                    if use_digest_fastpath:
                        exported = box.export_container_session(
                            data,
                            ident,
                            if_not_match=if_not_match,
                            digest_out=digest_out,
                            **elsewhere,
                        )
                    else:
                        exported = box.export_container_session(
                            data, ident, **elsewhere
                        )
                except box.HistoryPending as exc:
                    # Keep this session's last good archives and continue with the rest.
                    if (
                        not audited
                        and guarded_purge is None
                        and isinstance(state.get("db_hashes"), dict)
                        and ident in state["db_hashes"]
                    ):
                        state["db_hashes"].pop(ident, None)
                        digests_seeded = True
                    pending.append(str(exc))
                    reason = getattr(exc, "history_pending_reason", None)
                    if (
                        reason == "assistant-tail"
                        and re.fullmatch(
                            r"2\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)",
                            str(data.get("opencode_version") or ""),
                        )
                        is not None
                        and data.get("ready") is True
                        and report is not None
                        and (not report.manual or not report.recovery_attempted)
                        and runtime_safeguard.current() is None
                    ):
                        report.review_interrupted = True
                    normalized_reason = (
                        reason
                        if type(reason) is str
                        and reason in opencode_v2_io.PENDING_REASONS
                        else "unavailable"
                    )
                    pass_pending_reasons[normalized_reason] = (
                        pass_pending_reasons.get(normalized_reason, 0) + 1
                    )
                    if pending_reasons is not None:
                        pending_reasons[normalized_reason] = (
                            pending_reasons.get(normalized_reason, 0) + 1
                        )
                    counts["pending"] += 1
                    continue
                except box.BoxError as exc:
                    # Too large to copy: keep its last good archive and continue
                    # with the rest. A purge needs every session, and unverified
                    # cleanup must stop the whole sync.
                    if (
                        not getattr(exc, "history_session_oversized", False)
                        or getattr(exc, "history_source_cleanup_failed", False)
                        or history_recovery.local_cleanup_unverified(exc)
                        or audited
                        or guarded_purge is not None
                    ):
                        raise
                    if isinstance(state.get("db_hashes"), dict):
                        state["db_hashes"].pop(ident, None)
                        digests_seeded = True
                    oversized.append(ident)
                    startup_output.line(
                        f"oc-box: Session {ident} was not copied to the host: it is "
                        "larger than oc-box's size limit. It stays in the workspace.",
                        file=sys.stderr,
                        flush=True,
                    )
                    continue
                finally:
                    dt = time.monotonic() - phase
                    export_seconds += dt
                    source_seconds += dt
            counts["exported"] += 1
            if digest_out is not None and digest_out.get("unchanged") is True:
                was_interrupted = bool(digest_out.get("interrupted"))
                counts["interrupted"] += was_interrupted
                host_id = state.get("host_sessions", {}).get(ident)
                checkpoint = state.get("synced", {}).get(ident)
                if box.valid_session_id(host_id) and box._valid_sha256(checkpoint):
                    _update_db_hash(
                        ident,
                        host_id,
                        checkpoint,
                        archives / (host_id + ".json"),
                        interrupted=was_interrupted,
                        updated=False,
                    )
                counts["unchanged"] += 1
                continue
            if guarded_purge is not None and opencode_v2_io.INTERRUPTED in exported:
                raise box.BoxError(
                    "Guarded purge cannot discard history omitted by native export."
                )
            exported_interrupted = bool(exported.get(opencode_v2_io.INTERRUPTED))
            counts["interrupted"] += exported_interrupted
            if report is not None:
                report.phase = "private archive"
            phase = time.monotonic()
            # This freshly decoded export is private to the synchronous archive
            # step; untouched payload fields need not be deep-copied.
            archived = box.archive_session(exported, data, copy_payload=False)
            del exported
            target = archives / (archived["info"]["id"] + ".json")
            checkpoint = state.setdefault("synced", {}).get(ident)
            if guarded_purge is not None:
                guarded_purge.check_archive(ident, archived, target, checkpoint, state)
            digest = box._write_history_archive(
                target,
                archived,
                checkpoint,
                **(
                    {
                        "before_replace": lambda: guarded_purge.attest_replacement(
                            ident, target, checkpoint
                        )
                    }
                    if guarded_purge is not None and checkpoint is not None
                    else {"publish_gate": publish_archive}
                    if audited or recovery_fenced
                    else {}
                ),
            )
            now = time.monotonic()
            archive_seconds += now - phase
            phase = now
            if checkpoint == digest and ident not in force_reimport:
                if audited or guarded_purge is not None:
                    # A matching private JSON is not proof of the native host copy.
                    if report is not None:
                        report.phase = "host archive verification"
                    box.verify_host_archive(path, data, archived)
                if guarded_purge is not None:
                    guarded_purge.verified_archive(
                        ident, archived["info"]["id"], digest
                    )
                if (
                    digest_out is not None
                    and box._valid_sha256(digest_out.get("sha256"))
                    and state.get("host_sessions", {}).get(ident)
                    == archived["info"]["id"]
                ):
                    entry = box._export_digest_entry(
                        data,
                        ident,
                        archived["info"]["id"],
                        digest,
                        digest_out["sha256"],
                        target,
                    )
                    existing_digests = state.get("export_digests")
                    if entry is not None and (
                        not isinstance(existing_digests, dict)
                        or existing_digests.get(ident) != entry
                    ):
                        if not isinstance(existing_digests, dict):
                            state["export_digests"] = {}
                        state["export_digests"][ident] = entry
                        digests_seeded = True
                if (
                    not audited
                    and guarded_purge is None
                    and state.get("host_sessions", {}).get(ident)
                    == archived["info"]["id"]
                ):
                    _update_db_hash(
                        ident,
                        archived["info"]["id"],
                        digest,
                        target,
                        interrupted=exported_interrupted,
                        updated=False,
                    )
                counts["unchanged"] += 1
                continue
            try:
                _archive_to_host(
                    box,
                    path,
                    data,
                    archived,
                    target,
                    ident,
                    state,
                    report,
                    replace=ident in state.get("host_sessions", {})
                    or ident in force_reimport,
                    audited=audited,
                    guarded_purge=guarded_purge,
                    recovery_fenced=recovery_fenced,
                )
            except box.BoxError as exc:
                # These refusals come before anything on the host changes, so they
                # need not stop the other sessions. A purge needs every one, and
                # unverified cleanup must stop the whole sync.
                foreign = getattr(exc, "history_host_kept", False)
                unchecked = getattr(exc, "history_host_unchecked", False)
                # Recorded before any re-raise: the reporter drops the error text.
                if report is not None:
                    report.legacy_host_copies = not opencode_compat.native(archived)
                    if foreign:
                        report.kept_host_copies += (archived["info"]["id"],)
                    elif unchecked:
                        report.unchecked_host_copies += (archived["info"]["id"],)
                    elif getattr(exc, "history_host_children", False):
                        report.children_host_copies += (archived["info"]["id"],)
                if (
                    not (
                        foreign
                        or unchecked
                        or getattr(exc, "history_host_children", False)
                    )
                    or getattr(exc, "history_destination_cleanup_failed", False)
                    or history_recovery.local_cleanup_unverified(exc)
                    # A kept copy is a decision, not a fault of the recovery
                    # host; anything else still stops an audited pass.
                    or (audited and not foreign)
                    or guarded_purge is not None
                ):
                    raise
                if isinstance(state.get("db_hashes"), dict):
                    state["db_hashes"].pop(ident, None)
                    digests_seeded = True
                if foreign:
                    # Not ours to replace: forget any record that claimed it,
                    # so that purge and background sync leave it alone too.
                    state.get("host_sessions", {}).pop(ident, None)
                    state.get("synced", {}).pop(ident, None)
                    digests_seeded = True
                    foreign_hosts.append(archived["info"]["id"])
                elif unchecked:
                    unchecked_hosts.append(archived["info"]["id"])
                else:
                    kept_hosts.append(archived["info"]["id"])
                continue
            if report is not None:
                report.phase = "verified checkpoint write"
            state["synced"][ident] = digest
            state.setdefault("host_sessions", {})[ident] = archived["info"]["id"]
            entry = None
            if (
                digest_out is not None
                and box._valid_sha256(digest_out.get("sha256"))
                and not audited
                and guarded_purge is None
            ):
                entry = box._export_digest_entry(
                    data,
                    ident,
                    archived["info"]["id"],
                    digest,
                    digest_out["sha256"],
                    target,
                )
            if entry is not None:
                if not isinstance(state.get("export_digests"), dict):
                    state["export_digests"] = {}
                state["export_digests"][ident] = entry
            elif isinstance(state.get("export_digests"), dict):
                state["export_digests"].pop(ident, None)
            if not audited and guarded_purge is None:
                _update_db_hash(
                    ident,
                    archived["info"]["id"],
                    digest,
                    target,
                    interrupted=exported_interrupted,
                    updated=True,
                )
            elif isinstance(state.get("db_hashes"), dict):
                state["db_hashes"].pop(ident, None)
            if (
                audited
                or guarded_purge is not None
                or db_snapshot is None
                or (
                    isinstance(state.get("db_snapshot_stamp"), dict)
                    and state["db_snapshot_stamp"].get("disk_state_sha256")
                    != db_snapshot.get("disk_state_sha256")
                )
            ):
                state.pop("db_snapshot_stamp", None)
            with (
                history_recovery.admit()
                if audited or recovery_fenced
                else contextlib.nullcontext()
            ):
                box.atomic_json(box.session_file(path), state)
            digests_seeded = False
            if guarded_purge is not None:
                guarded_purge.verified_archive(ident, archived["info"]["id"], digest)
            counts["updated"] += 1
            destination_seconds += time.monotonic() - phase
        if (
            not audited
            and guarded_purge is None
            and not pending
            and not kept_hosts
            and not foreign_hosts
            and not unchecked_hosts
            and not oversized
            and db_snapshot is not None
            and box._valid_sha256(db_snapshot.get("disk_state_sha256"))
            and state.get("sessions")
        ):
            cur_sids = list(state.get("sessions", []))
            db_h_map = state.get("db_hashes")
            stamp_inelig = sorted(
                (
                    db_ineligible
                    | {
                        sid
                        for sid in cur_sids
                        if not isinstance(db_h_map, dict)
                        or not box._valid_db_hash_entry(db_h_map.get(sid))
                    }
                )
                & set(cur_sids)
            )
            hashes_commit = (
                box._db_hashes_commitment(db_h_map, cur_sids, set(stamp_inelig))
                if isinstance(db_h_map, dict)
                else None
            )
            if hashes_commit is not None:
                new_stamp = {
                    "disk_state_sha256": db_snapshot["disk_state_sha256"],
                    "schema_sha256": db_snapshot["schema_sha256"],
                    "ctx": box._db_snapshot_stamp_context(
                        data,
                        db_snapshot["disk_state_sha256"],
                        db_snapshot["schema_sha256"],
                        box._inventory_sids_sha256(cur_sids),
                        stamp_inelig,
                        hashes_commit,
                    ),
                    "ineligible": stamp_inelig,
                }
                if state.get("db_snapshot_stamp") != new_stamp:
                    state["db_snapshot_stamp"] = new_stamp
                    digests_seeded = True
            elif "db_snapshot_stamp" in state:
                state.pop("db_snapshot_stamp", None)
                digests_seeded = True
        elif "db_snapshot_stamp" in state:
            state.pop("db_snapshot_stamp", None)
            if not audited and guarded_purge is None:
                digests_seeded = True
        if digests_seeded and not audited and guarded_purge is None:
            with (
                history_recovery.admit()
                if history_recovery.FENCE.get() is not None
                else contextlib.nullcontext()
            ):
                box.atomic_json(box.session_file(path), state)
        if detailed:
            if source_mode in ("private-endpoint", "post-stop-reader"):
                if not use_db_hash_fastpath:
                    db_fastpath_field = (
                        ", db_fastpath=off" if source_mode == "private-endpoint" else ""
                    )
                elif db_snapshot is not None:
                    db_fastpath_field = f", db_fastpath={db_fastpath_hits}"
                elif not state.get("sessions"):
                    db_fastpath_field = ", db_fastpath=0"
                else:
                    db_fastpath_field = (
                        f", db_fastpath=0({db_fastpath_reason or 'unavailable'})"
                    )
            else:
                db_fastpath_field = ""
            startup_output.line(
                f"oc-box: History sync summary: source={source_mode}, "
                f"sessions={counts['sessions']}, exported={counts['exported']}, "
                f"unchanged={counts['unchanged']}, updated={counts['updated']}, "
                f"pending={counts['pending']}{db_fastpath_field}, "
                f"elapsed={time.monotonic() - started:.1f}s.",
                flush=True,
            )
            startup_output.line(
                "oc-box: History phase timing: "
                f"inventory={inventory_seconds:.1f}s, exports={source_seconds:.1f}s, "
                f"private archives={archive_seconds:.1f}s, host verification and checkpoint={destination_seconds:.1f}s.",
                flush=True,
            )
        if counts["interrupted"] and not lifecycle_output.concise():
            startup_output.line(
                f"oc-box: {counts['interrupted']} session(s) contain unfinished work from an "
                "interrupted run that native OpenCode omits from its export; their archives "
                "mirror that export and record the omitted count.",
                flush=True,
            )
        foreign = ", ".join(foreign_hosts[:5]) + (
            ", ..." if len(foreign_hosts) > 5 else ""
        )
        export_command = (
            "opencode export"
            if opencode_compat.major(data.get("opencode_version", "1.0.0")) == 1
            else "opencode session export"
        )
        kept = " ".join(
            text
            for affected, text in (
                (
                    kept_hosts,
                    f"{len(kept_hosts)} session(s) not updated: the host archive has "
                    "linked child sessions, and replacing it would delete them "
                    f"({', '.join(kept_hosts[:5])}). Other sessions were "
                    "synchronized. Remove those child sessions on the host, then "
                    "sync again.",
                ),
                (
                    foreign_hosts,
                    f"{len(foreign_hosts)} session(s) not updated: the host "
                    "conversation has content the workspace copy lacks, so it was left "
                    f"as it is ({foreign}). To keep what it holds, save it first "
                    f"with `{export_command} ID > ID.json`. Then delete it on the "
                    "host and sync again. Other sessions were synchronized.",
                ),
                (
                    unchecked_hosts,
                    f"{len(unchecked_hosts)} session(s) not updated: the host "
                    "conversation could not be checked, so it was left as it is "
                    f"({', '.join(unchecked_hosts[:5])}). Other sessions were "
                    "synchronized. Sync again. If this repeats, look at it on the "
                    "host and delete it there if you do not need it.",
                ),
            )
            if affected
        )
        skipped = (
            f"{len(oversized)} session(s) not updated: larger than oc-box's size limit. "
            "Their last archives are retained and other sessions were synchronized."
        )
        if pending:
            if pending_reasons:
                report.pending_reasons = pending_reasons
            raise box.HistoryPending(
                f"{len(pending)} session(s) not settled yet: "
                + "; ".join(dict.fromkeys(pending))
                + " Their last archives are retained and other sessions were synchronized."
                + (" " + kept if kept else "")
                + (" " + skipped if oversized else "")
            )
        if oversized:
            error = box.BoxError(skipped + (" " + kept if kept else ""))
            error.history_session_oversized = True
            raise error
        if kept:
            raise box.BoxError(kept)
        return bool(state.get("sessions"))
    finally:
        _record_timings()

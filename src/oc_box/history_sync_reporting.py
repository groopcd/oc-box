"""Classify history failures and report final outcomes after cleanup."""

import contextlib
import shlex
import sys
import time

if __package__:
    from . import (
        history_reader,
        history_recovery,
        lifecycle_output,
        opencode_compat,
        opencode_v2_io,
        startup_output,
    )
else:
    import history_reader
    import history_recovery
    import lifecycle_output
    import opencode_compat
    import opencode_v2_io
    import startup_output


def _open_folder_hint():
    """Say which folder permissions stop history sync, and how to mend them."""
    folders = history_reader.folders_writable_by_others()
    if not folders:
        return ""
    names = " ".join(shlex.quote(str(folder)) for folder in folders)
    return (
        "Others can write to OpenCode's history files, which stops live history "
        f"sync and recovery. If that is not intended, run: chmod -R go-w {names}"
    )


def warn_host_service(version):
    """Give an advisory about registrations without using the service."""
    if opencode_compat.major(version) != 2:
        return
    hint = _open_folder_hint()
    if hint:
        lifecycle_output.record(
            "lifecycle.notice", level="warn", reason="host-service-state"
        )
        startup_output.line(f"oc-box: {hint}", file=sys.stderr, flush=True)
        return
    try:
        if not history_reader.host_service_registration_present(time.monotonic() + 0.1):
            return
    except (history_reader.Refusal, OSError, ValueError):
        return
    lifecycle_output.record(
        "lifecycle.notice", level="warn", reason="host-service-state"
    )
    startup_output.line(
        "oc-box: Found a host OpenCode service registration. "
        "Background history sync may defer writes, and automatic history recovery may be unavailable.",
        file=sys.stderr,
        flush=True,
    )


def _announce_history_synced(*, recovered=False):
    with contextlib.suppress(OSError, ValueError):
        startup_output.line(
            "Session history synced to your normal host OpenCode database"
            + (" using the post-stop fallback." if recovered else "."),
            flush=True,
        )


def _history_compatibility_refusal(box, error):
    reason = getattr(error, "history_compatibility_category", None)
    if history_recovery.compatibility_category(reason) is not None:
        return reason
    if isinstance(error, box.HistoryWaitTimeout):
        reason = error.recovery_reason
        if history_recovery.compatibility_category(reason) is not None:
            return reason
    return None


def _history_failure_reason(box, error):
    reader = getattr(error, "history_reader_category", None)
    if (
        getattr(error, "history_source_cleanup_failed", False)
        or getattr(error, "history_destination_cleanup_failed", False)
        or history_recovery.local_cleanup_unverified(error)
        or reader in ("cleanup-failed", "history-cleanup")
    ):
        return "cleanup-unverified"
    if isinstance(error, (KeyboardInterrupt, SystemExit)):
        return "cancelled"
    compatibility = history_recovery.compatibility_category(
        box._history_compatibility_refusal(error)
    ) or history_recovery.compatibility_category(reader)
    if compatibility is not None:
        return compatibility
    if isinstance(error, box.HistoryWaitTimeout):
        return "timeout"
    if getattr(error, "history_write_intent_unresolved", False):
        return "destination-unverified"
    if getattr(error, "history_source_read_failed", False) is True:
        return "transport"
    if isinstance(error, box.HistoryPending):
        return "pending"
    if getattr(error, "history_session_oversized", False):
        return "session-size"
    return "sync-failed"


# Refusals that open folder permissions can cause.
_FOLDER_REASONS = frozenset(("blob-state", "database-unsafe", "host-service-state"))


_HISTORY_FAILURE_DETAILS = {
    "cancelled": "the operation was interrupted",
    "pending": "some sessions were still unsettled",
    "schema": "the OpenCode compatibility contract was not recognized",
    "stop-requested": "a workspace stop was requested",
    "session-size": "some sessions are larger than oc-box's size limit",
    "sync-failed": "verification did not finish",
    "transport": "the live history source connection did not finish",
    "timeout": "OpenCode activity did not settle",
    "snapshot-timeout": "the post-stop history copy reached its time limit",
    "destination-unverified": "an earlier host archive write could not be verified",
    "engine-unverified": "the local rootless Podman engine could not be verified",
    "migration-state": "the OpenCode store migration state could not be verified",
    "project-state": "an OpenCode project checkout could not be verified",
    "push-state": "the OpenCode store contains durable push state",
    "space-state": "the OpenCode store's space epoch could not be verified",
    "workspace-state": "the OpenCode store contains idle workspace suspension state",
    "unsupported-version": "this OpenCode version is not supported for post-stop recovery",
    "video-state": "the OpenCode store contains durable video state",
    "machine-state": "the OpenCode store contains paired-machine state",
    "blob-state": "the OpenCode blob store could not be shown safe from native cleanup",
    "host-service-state": "a host OpenCode service registration is present or could not be ruled out",
}


_HISTORY_PHASES = frozenset(
    (
        "waiting for native history",
        "source inventory",
        "source export",
        "private archive",
        "host archive replacement",
        "host archive verification",
        "verified checkpoint write",
    )
)


_HISTORY_SOURCE_INSPECT_FIRST = (
    "project-state",
    "migration-state",
    "push-state",
    "workspace-state",
    "database-schema",
    "space-schema",
    "space-state",
    "blob-schema",
)


def _name_held_host_copies(box, report):
    """Name held back conversations: fixed text and session IDs only."""
    export = (
        "opencode export" if report.legacy_host_copies else "opencode session export"
    )
    for held, problem, remedy in (
        (
            report.kept_host_copies,
            "holds content the workspace copy lacks",
            f"To replace it, save it first with '{export} ID > ID.json' if "
            "you need it, delete it with 'opencode session delete ID', then run "
            "'oc-box sync' again.",
        ),
        (
            report.unchecked_host_copies,
            "could not be checked",
            "Run 'oc-box sync' again. If this repeats, look at it on the host and "
            "delete it there if you do not need it.",
        ),
        (
            report.children_host_copies,
            "has linked child conversations that replacing it would delete",
            "Save those child conversations if you need them, delete them on the "
            "host, then run 'oc-box sync' again.",
        ),
    ):
        named = [ident for ident in dict.fromkeys(held) if box.valid_session_id(ident)]
        if not named:
            continue
        more = f" and {len(named) - 5} more" if len(named) > 5 else ""
        with contextlib.suppress(OSError, ValueError):
            startup_output.line(
                f"oc-box: Not updated, the host copy {problem}: "
                f"{', '.join(named[:5])}{more}. It was not replaced. {remedy}",
                file=sys.stderr,
                flush=True,
            )


def _report_history_result(box, report, *, recovered, error, wait_helper_only=False):
    """Emit the final archive outcome after required cleanup."""
    concise = lifecycle_output.concise()
    reason = report.reason
    source_refusal = getattr(error, "history_source_category", None)
    inspect_source = (
        report.manual
        and not report.recovery_attempted
        and source_refusal in _HISTORY_SOURCE_INSPECT_FIRST
    )
    interruption = " Interrupted work may be incomplete." if report.interrupted else ""
    cleared_note = (
        f" Cleared {report.orphaned_jobs_cleared} orphaned background job row(s) after shutdown."
        if report.orphaned_jobs_cleared > 0
        else ""
    )
    if reason == "cleanup-unverified" and wait_helper_only:
        level, outcome = "error", "failure"
        message = (
            "History not synced: oc-box could not confirm that the read-only helper "
            "waiting for OpenCode closed cleanly. The sync at exit did not run, so "
            f"it wrote nothing to the host.{interruption} Container data retained. "
            "Run 'oc-box sync'."
        )
    elif reason == "cleanup-unverified":
        level, outcome = "error", "failure"
        retry = (
            "before any retry."
            if report.recovery_attempted
            or getattr(error, "history_write_intent_unresolved", False)
            else "before retrying with 'oc-box sync'."
        )
        message = (
            f"History sync cleanup could not be verified.{interruption} Container data retained. "
            "Inspect the workspace on the host " + retry
        )
    elif recovered:
        level, outcome, reason = "warn", "success", "interrupted"
        message = (
            "No history to sync. Interrupted work may be incomplete."
            if report.populated is False
            else "Persisted history synced. Earlier interrupted work may be incomplete."
            if report.manual
            else "Available history synced. Interrupted work may be incomplete."
        ) + cleared_note
    elif reason is not None:
        level = "warn" if report.verified or reason == "cancelled" else "error"
        outcome = (
            "cancelled" if reason in ("cancelled", "stop-requested") else "failure"
        )
        status = "History partially synced" if report.verified else "History not synced"
        detail = _HISTORY_FAILURE_DETAILS.get(reason, "verification did not finish")
        guidance = interruption
        quiet_refused = (
            reason == "sync-failed"
            and report.manual
            and isinstance(source_refusal, str)
            and source_refusal in opencode_v2_io.HISTORY_SOURCE_ERRORS
        )
        if reason == "sync-failed" and report.phase in _HISTORY_PHASES:
            guidance += f" Last phase: {report.phase}."
        if reason in ("schema", "unsupported-version"):
            guidance += (
                " Check for an oc-box update first; update OpenCode if necessary. "
                "Do not reset or downgrade workspace state."
            )
        if reason == "destination-unverified" or getattr(
            error, "history_write_intent_unresolved", False
        ):
            message = (
                f"{status}: {detail}.{guidance} "
                "The host archive outcome is unconfirmed. Container data retained; "
                "independently verify the destination before any retry."
            )
        elif quiet_refused:
            next_step = (
                "Free some disk space, then run 'oc-box sync' again."
                if source_refusal == "copy-space"
                else "Remove the files in the workspace's /etc/opencode, then run "
                "'oc-box sync' again."
                if source_refusal == "system-config"
                else "Inspect the native state before retrying."
                if inspect_source
                else "For a compatible stopped workspace, use 'oc-box sync --persisted'."
            )
            message = (
                f"{status}: the private history source refused ({source_refusal}). "
                f"Container data retained; standalone export was not retried.{cleared_note} {next_step}"
            )
        elif reason == "pending" and report.manual:
            if report.recovery_attempted:
                pending_guidance = (
                    "Repeating an unchanged sync cannot settle unfinished native history. "
                    "Use 'oc-box sync --persisted --lifecycle-diagnostics' "
                    "for the fixed source reason and timings."
                )
            else:
                pending_guidance = "Sync does not settle unfinished work. Resolve it in OpenCode before syncing again."
                if concise:
                    pending_guidance += " Use 'oc-box sync --lifecycle-diagnostics' for pending reasons and timings."
                elif report.pending_reasons:
                    details = "; ".join(
                        f"{opencode_v2_io.PENDING_REASONS[key]}: {count}"
                        for key, count in sorted(report.pending_reasons.items())
                    )
                    pending_guidance = f"Pending reasons: {details}. {pending_guidance}"
                if report.review_interrupted:
                    pending_guidance += (
                        " To review interrupted subagent runs, reopen this workspace and run "
                        "'oc-box sync --repair-interrupted' in a second host terminal."
                    )
            message = (
                f"{status}: {detail}.{guidance} "
                f"Newly verified: {report.updated_sessions}; "
                f"already checkpointed: {report.unchanged_sessions}; "
                f"pending: {report.pending_sessions}. "
                f"Container data and prior archives retained.{cleared_note} {pending_guidance}"
            )
        elif reason == "pending":
            # An exit sync holds back the whole conversation; one the user runs
            # copies what finished, so name it.
            pending_guidance = (
                "Sync does not settle unfinished work; resolve it in OpenCode. "
                "To copy what has finished, run 'oc-box sync'."
            )
            if report.review_interrupted:
                if report.orphaned_jobs_checked:
                    pending_guidance += (
                        " To review interrupted subagent runs, reopen this workspace and run "
                        "'oc-box sync --repair-interrupted' in a second host terminal."
                    )
                else:
                    pending_guidance += (
                        " To review interrupted runs, reopen this workspace and run "
                        "'oc-box sync --repair-interrupted' in a second host terminal "
                        "(or run it while stopped to clear stale job rows)."
                    )
            counts_summary = (
                f" Pending: {report.pending_sessions}."
                if report.pending_sessions
                else ""
            )
            message = (
                f"{status}: {detail}.{guidance}{counts_summary} "
                f"Container data and prior archives retained.{cleared_note} {pending_guidance}"
            )
        elif report.manual and report.recovery_attempted:
            message = (
                f"{status}: {detail}.{guidance} "
                f"Container data retained; ordinary startup was not attempted.{cleared_note}"
            )
        else:
            message = (
                f"{status}: {detail}.{guidance} "
                f"Container data retained; retry with 'oc-box sync'.{cleared_note}"
            )
    elif report.populated is not None:
        level, outcome = "info", "success"
        reason = None if report.populated else "not-needed"
        message = "History synced." if report.populated else "No history to sync."
        if report.populated and report.omitted_interrupted_assistants:
            message += (
                " Unfinished work from an interrupted run was left out; it stays in "
                "the workspace."
            )
        message += cleared_note
    else:
        return
    lifecycle_output.record(
        "history.result",
        level=level,
        stage="history-recovery" if report.recovery_attempted else "history-sync",
        reason=history_recovery.journal_reason(reason),
        outcome=outcome,
    )
    if (
        concise
        or inspect_source
        or reason == "destination-unverified"
        or (report.manual and not report.recovery_attempted and reason == "pending")
    ):
        if error is not None:
            error.history_outcome_reported = True
        try:
            startup_output.line(
                message,
                file=sys.stdout if outcome == "success" else sys.stderr,
                flush=True,
            )
        except (OSError, ValueError):
            # A closed output stream cannot turn a verified sync into failure.
            return
    if reason is not None and {reason, source_refusal} & _FOLDER_REASONS:
        hint = _open_folder_hint()
        if hint:
            with contextlib.suppress(OSError, ValueError):
                startup_output.line(f"oc-box: {hint}", file=sys.stderr, flush=True)
    # Deleting a host copy is no advice to give while its state is unverified.
    if report.reason not in (
        "cleanup-unverified",
        "destination-unverified",
    ) and not getattr(error, "history_write_intent_unresolved", False):
        _name_held_host_copies(box, report)

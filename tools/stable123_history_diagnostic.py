"""Forward the exact source's external history runner; emit only closed archive refusal fields."""

import importlib
import importlib.util
import os
from pathlib import Path
import sys
import traceback


path = Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("source_pinned_history_runner", path)
runner = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = runner
spec.loader.exec_module(runner)
original = runner.load_source
diagnostic_output = os.fdopen(os.dup(sys.stdout.fileno()), "w", buffering=1)


def load_source(*args, **kwargs):
    loaded = original(*args, **kwargs)
    archive = importlib.import_module("oc_box.host_archive_service")
    direct = archive.archive_session_direct

    def trace_identity(method, label):
        def observed(*args, **kwargs):
            try:
                return method(*args, **kwargs)
            except archive.DirectArchiveError as exc:
                if exc.category == "identity":
                    location = traceback.extract_tb(exc.__traceback__)[-1].lineno
                    print(
                        f"host-archive-identity-check step={label} line={location}",
                        file=diagnostic_output,
                        flush=True,
                    )
                raise

        return observed

    archive._Child.check = trace_identity(archive._Child.check, "process")
    archive._Child.own_socket = trace_identity(archive._Child.own_socket, "socket")
    archive._authenticated_peer = trace_identity(
        archive._authenticated_peer, "auth-peer"
    )
    archive._verify_ready = trace_identity(archive._verify_ready, "native-readiness")

    def observe(*args, **kwargs):
        try:
            return direct(*args, **kwargs)
        except archive.DirectArchiveError as exc:
            assert exc.category in archive.CATEGORIES
            print(
                f"host-archive-refusal category={exc.category} mutated={str(exc.mutated).lower()} "
                f"cleanup_failed={str(exc.history_destination_cleanup_failed).lower()}",
                file=diagnostic_output,
                flush=True,
            )
            raise

    archive.archive_session_direct = observe
    return loaded


runner.load_source = load_source
reproduction = runner.RecoveryHarness.reproduction


def observe_reproduction(harness):
    try:
        return reproduction(harness)
    except runner.Refusal:
        facts = (
            isinstance(harness.timeout, harness.box.HistoryWaitTimeout),
            getattr(harness.timeout, "recovery_eligible", None) is True,
            harness.cancelled_pairs >= 2,
            not getattr(harness.timeout, "interrupted_foreground", False),
            harness.elapsed >= 29,
            harness.owner_closed is True,
        )
        print(
            "host-recovery-oracle " + "".join("1" if fact else "0" for fact in facts),
            file=diagnostic_output,
            flush=True,
        )
        raise


runner.RecoveryHarness.reproduction = observe_reproduction
warning_check = runner.RecoveryHarness.verify_interruption_warning


def observe_warning(harness):
    try:
        return warning_check(harness)
    except runner.Refusal:
        output = harness.output.splitlines()
        warning = harness.warning
        facts = (
            "Available history synced. Interrupted work may be incomplete." in output,
            "Checked persisted history snapshots were synchronized after stopping the workspace."
            in warning,
            "Execution was interrupted; completion notices or final results may be missing."
            in warning,
            "Background work is not declared complete." in warning,
            "The original history-wait failure remains nonzero." in warning,
            any(line.startswith("History synced.") for line in output),
        )
        print(
            "host-recovery-warning " + "".join("1" if fact else "0" for fact in facts),
            file=diagnostic_output,
            flush=True,
        )
        raise


runner.RecoveryHarness.verify_interruption_warning = observe_warning
raise SystemExit(runner.main(sys.argv[2:]))

"""Forward the exact source's external history runner; emit only closed archive refusal fields."""

import importlib
import importlib.util
import os
from pathlib import Path
import sys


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
raise SystemExit(runner.main(sys.argv[2:]))

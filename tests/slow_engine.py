"""A slow engine on a fake clock, to test time limits without waiting."""

import contextlib
import subprocess
from types import SimpleNamespace
from unittest.mock import patch

from oc_box import history_recovery, oc_box as box


@contextlib.contextmanager
def slow_engine(respond, seconds):
    """Run the real ``box.run`` against Podman calls that take fake seconds.

    ``respond(args)`` performs one call and returns its stdout; ``seconds(args)``
    is how long it takes. A call that outlasts its timeout does nothing.
    """
    clock = [0.0]

    def run(command, **options):
        args = [item for item in command[1:] if item != "--remote=false"]
        cost, limit = seconds(args), options["timeout"]
        if cost > limit:
            clock[0] += limit
            raise subprocess.TimeoutExpired(command, limit)
        clock[0] += cost
        options["stdout"].write(respond(args).encode())
        return subprocess.CompletedProcess(command, 0)

    with (
        patch.object(
            history_recovery, "time", SimpleNamespace(monotonic=lambda: clock[0])
        ),
        patch.object(subprocess, "run", side_effect=run),
    ):
        yield

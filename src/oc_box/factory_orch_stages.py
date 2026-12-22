"""Coordinator-side combine, verify and apply. Not built yet: both refuse."""

if __package__:
    from .factory_orch_protocol import Outcome
else:
    from factory_orch_protocol import Outcome


def run_combine_and_verify(ctx):
    return Outcome("failed", "engine")


def run_apply(ctx):
    """Refuse: the run stays ready and the checkout is not touched."""
    return Outcome("ready", "engine")

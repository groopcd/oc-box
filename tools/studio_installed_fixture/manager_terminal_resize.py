"""The one closed dock-resize preflight while dimension input is unsupported.

The plan check accepts no action callback and cannot request a resize.
Its kernel size samples are distinct from AX's local viewport statement,
popup fitting, and native attachment authority.
"""

from dataclasses import dataclass
from time import monotonic_ns

from oc_box.studio_terminal_size import ShellSize, TerminalSizeUnverified

from . import manager_terminal_movement as movement


# Only the reviewed synthetic dock resize plan is admitted here.
_INITIAL_SIZE = (80, 24)
_REQUESTED_SIZE = (82, 25)
_REFUSED = "stock-terminal-dimension-bound-trace-unavailable"


@dataclass(frozen=True, slots=True)
class ResizeRefusal:
    requested: tuple[int, int]
    before: tuple[int, int]
    after: tuple[int, int]
    reason: str


class _Refusal:
    def __init__(self, before):
        self._before = before
        self._refused_at = monotonic_ns()

    def confirm(self, after):
        """Return one no-dispatch/unchanged-size observation from the same scope."""
        before, self._before = self._before, None
        if (
            before is None
            or type(after) is not ShellSize
            or not before._follows_on_same_shell(after, since=self._refused_at)
            or after.dimensions != before.dimensions
        ):
            raise TerminalSizeUnverified()
        return ResizeRefusal(
            _REQUESTED_SIZE, before.dimensions, after.dimensions, _REFUSED
        )


def refuse_resize(plan, before):
    """Check the broker plan without taking an action loan or writing input.

    Call `confirm(after)` with the next kernel sample from the same original
    scope. A precollected sample cannot establish the later state. No live
    carrier export exists; equality does not exclude away-and-back changes
    or establish what the browser or controller did.
    """
    if (
        type(plan) is not movement.TerminalMovementPlan
        or plan.dock_size != _REQUESTED_SIZE
        or type(before) is not ShellSize
        or not before._issued()
        or before.dimensions != _INITIAL_SIZE
    ):
        raise TerminalSizeUnverified()
    try:
        plan.broker_action(movement.TerminalStep.DOCK_RESIZE)
    except movement.TerminalMovementUnavailable as refused:
        if str(refused) == _REFUSED:
            return _Refusal(before)
    raise TerminalSizeUnverified()

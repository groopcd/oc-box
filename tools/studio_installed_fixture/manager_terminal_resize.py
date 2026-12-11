"""Kernel-bracketed dock resize and popup fit verification on the same shell.

Every resize check requires a genuinely issued pre-transition `ShellSize` and
the next sequential kernel sample from the exact same pinned slave after the
reviewed action or popup layout fit. Kernel geometry is verified separately
from AX's local viewport statement and never inferred from browser copy.
"""

from dataclasses import dataclass
from time import monotonic_ns
from weakref import finalize, ref

from oc_box.studio_terminal_size import ShellSize, TerminalSizeUnverified
from oc_box.web_manager_terminal_view import valid_viewport_size

from . import manager_terminal_movement as movement, xorg_click_broker


_INITIAL_SIZE = (80, 24)
_REQUESTED_SIZE = (82, 25)
_REFUSED = "stock-terminal-dimension-bound-trace-unavailable"
_DOCK_MODES = frozenset({"exact-size", "drag", "keyboard"})
_VERIFIED_RESIZES: dict[int, tuple[ref, tuple]] = {}


def _record_resize(observation, provenance):
    key = id(observation)
    _VERIFIED_RESIZES[key] = (ref(observation), provenance)
    finalize(observation, _VERIFIED_RESIZES.pop, key, None)


def is_verified_resize(observation):
    """True only for a ResizeObservation issued by _PendingResize.confirm."""
    if type(observation) is not ResizeObservation:
        return False
    entry = _VERIFIED_RESIZES.get(id(observation))
    return entry is not None and entry[0]() is observation


@dataclass(frozen=True, slots=True)
class ResizeRefusal:
    requested: tuple[int, int]
    before: tuple[int, int]
    after: tuple[int, int]
    reason: str


@dataclass(frozen=True)
class ResizeObservation:
    """Verified kernel PTY transition on the exact same pinned shell."""

    step: movement.TerminalStep
    mode: str
    requested: tuple[int, int]
    before: tuple[int, int]
    after: tuple[int, int]
    action: xorg_click_broker.Action | None


class _PendingResize:
    def __init__(self, before, requested, action, step, mode):
        self._before = before
        self._requested = requested
        self._action = action
        self._step = step
        self._mode = mode
        self._started_at = monotonic_ns()

    def confirm(self, after):
        """Require the next sequential sample on the same shell to match target."""
        before, self._before = self._before, None
        if (
            before is None
            or type(after) is not ShellSize
            or not before._follows_on_same_shell(after, since=self._started_at)
            or after.dimensions != self._requested
            or after.dimensions == before.dimensions
        ):
            raise TerminalSizeUnverified()
        result = ResizeObservation(
            self._step,
            self._mode,
            self._requested,
            before.dimensions,
            after.dimensions,
            self._action,
        )
        _record_resize(
            result, (self._step, self._mode, before.dimensions, after.dimensions)
        )
        return result


def begin_resize(
    plan,
    before,
    *,
    step=movement.TerminalStep.DOCK_RESIZE,
    mode=None,
    requested=None,
):
    """Bracket a reviewed DOCK_RESIZE or layout-triggered POPUP_FIT transition.

    Call `confirm(after)` with the next sequential kernel `ShellSize` sample
    from the same pinned shell after the browser transition completes. Fails
    closed on unissued/foreign samples, mismatched initial/final geometry, or
    an unexpected broker action contract.
    """
    if (
        type(plan) is not movement.TerminalMovementPlan
        or type(step) is not movement.TerminalStep
        or step
        not in (movement.TerminalStep.DOCK_RESIZE, movement.TerminalStep.POPUP_FIT)
        or type(before) is not ShellSize
        or not before._issued()
    ):
        raise TerminalSizeUnverified()
    try:
        action = plan.broker_action(step)
    except (movement.TerminalMovementUnavailable, ValueError):
        raise TerminalSizeUnverified() from None

    if step is movement.TerminalStep.DOCK_RESIZE:
        chosen_mode = "exact-size" if mode is None else mode
        if (
            type(chosen_mode) is not str
            or chosen_mode not in _DOCK_MODES
            or type(action) is not xorg_click_broker.Action
            or action.role != movement.TerminalStep.DOCK_RESIZE.value[0]
            or action.point != plan.dock_resize
        ):
            raise TerminalSizeUnverified()
        if chosen_mode == "exact-size":
            if before.dimensions != _INITIAL_SIZE or (
                requested is not None and requested != plan.dock_size
            ):
                raise TerminalSizeUnverified()
            target = plan.dock_size
        else:
            target = plan.dock_size if requested is None else requested
            if (
                type(target) is not tuple
                or len(target) != 2
                or not valid_viewport_size(*target)
                or target == before.dimensions
            ):
                raise TerminalSizeUnverified()
    else:
        chosen_mode = "popup-fit" if mode is None else mode
        if (
            chosen_mode != "popup-fit"
            or requested is not None
            or action is not None
            or before.dimensions
            not in (plan.dock_size, (plan.dock_size[0] + 1, plan.dock_size[1]))
            or plan.fit_size == before.dimensions
        ):
            raise TerminalSizeUnverified()
        target = plan.fit_size
    return _PendingResize(before, target, action, step, chosen_mode)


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
    """Verify an explicitly unavailable dock-resize plan does not alter the shell.

    With reviewed DOCK_RESIZE admitted on the broker, ordinary plans fail this
    no-dispatch refusal check and must use `begin_resize` instead.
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

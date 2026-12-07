"""Installed Studio Terminal proposal and bounded movement observation plan.

The existing broker can trace the original document's attachment proposal.
It cannot yet trace a dimension-bound resize or a popup transition. The
movement schedule explicitly withholds dispatch and native evidence there.
"""

from dataclasses import dataclass
from enum import Enum
import re
from time import monotonic

from oc_box.web_manager_terminal_view import valid_viewport_size

from . import foreground_clicks, foreground_invitation, stock_terminal_window as window
from . import stock_window as ax, terminal_attach_button, xorg_click_broker
from .send_coordination import HeldSendChild
from .x11_delivery import Target
from .xorg_click_trace import RoutedClick


class TerminalStep(Enum):
    ATTACH = (terminal_attach_button.ROLE, terminal_attach_button.LABEL)
    DOCK_SIZE_CONTROLS = ("terminal-dock-size-controls", "Set exact size")
    DOCK_RESIZE = ("terminal-dock-resize", "Resize local client")
    POPOUT = ("terminal-popout", "Open in new window")
    POPUP_FIT = ("terminal-popup-fit", None)  # Layout-triggered; no extra click.
    REDOCK = ("terminal-redock", "Return to dock and close window")


_CATEGORY = "installed-stock-terminal-movement-unverified"
_UNAVAILABLE = {
    TerminalStep.DOCK_SIZE_CONTROLS: "stock-terminal-size-controls-trace-unavailable",
    TerminalStep.DOCK_RESIZE: "stock-terminal-dimension-bound-trace-unavailable",
    TerminalStep.POPOUT: "stock-terminal-popup-transition-trace-unavailable",
    TerminalStep.POPUP_FIT: "stock-terminal-native-fit-readback-unavailable",
    TerminalStep.REDOCK: "stock-terminal-popup-return-trace-unavailable",
}


class TerminalMovementUnavailable(ValueError):
    """One fixed missing-evidence category; the scheduled action was not run."""


def _require(ok):
    ax._require(ok, _CATEGORY)


def _point(value):
    return (
        type(value) is tuple
        and len(value) == 2
        and all(type(n) is int and 0 <= n <= 32767 for n in value)
    )


def _size(value):
    return type(value) is tuple and len(value) == 2 and valid_viewport_size(*value)


@dataclass(frozen=True, slots=True, repr=False)
class TerminalMovementPlan:
    """Fixed reviewed clicks, exact size input and an automatic fit observation."""

    attach: tuple[int, int]
    dock_size_controls: tuple[int, int]
    dock_resize: tuple[int, int]
    popout: tuple[int, int]
    redock: tuple[int, int]
    dock_size: tuple[int, int]
    fit_size: tuple[int, int]

    def __post_init__(self):
        _require(
            all(
                _point(point)
                for point in (
                    self.attach,
                    self.dock_size_controls,
                    self.dock_resize,
                    self.popout,
                    self.redock,
                )
            )
            and _size(self.dock_size)
            and _size(self.fit_size)
            and self.dock_size != (80, 24)
            and self.fit_size != self.dock_size
        )

    def schedule(self):
        """The open-popup path. An observed blocked popup ends it at Open."""
        return (
            (TerminalStep.ATTACH, self.attach),
            # This also needs bounded trusted size-field entry and readback
            # before the separately traced Resize click.
            (TerminalStep.DOCK_SIZE_CONTROLS, self.dock_size_controls),
            (TerminalStep.DOCK_RESIZE, self.dock_resize),
            (TerminalStep.POPOUT, self.popout),
            (TerminalStep.POPUP_FIT, None),
            (TerminalStep.REDOCK, self.redock),
        )

    def broker_action(self, step):
        """Admit only steps with their own current Xorg and native contract."""
        _require(type(step) is TerminalStep)
        if step is not TerminalStep.ATTACH:
            raise TerminalMovementUnavailable(_UNAVAILABLE[step])
        return xorg_click_broker.Action(step.value[0], self.attach)


def propose_and_review(
    witness, clicks, held, plan, *, xid, workspace, project, expected_pty, deadline
):
    """Trace the proposal once, then give the exact original host review answer.

    The caller must independently have the original carrier-prepared PTY ID.
    Never derive it from the prompt being approved, the page, or its URL. The
    ordered parent currently has no live transfer of that preparation evidence.
    A missing ID refuses before any click. A review answer does not prove
    attach, native control, size, or cleanup.
    """
    _require(
        type(witness) is window._TerminalWindow
        and type(clicks) is foreground_clicks.ForegroundClicks
        and type(held) is HeldSendChild
        and type(plan) is TerminalMovementPlan
        and witness._phase == "original"
        and clicks._tab is witness._tab
        and clicks._browser is witness._browser
        and clicks._browser._binding is clicks._tab
        and clicks._foreground.process is held._process
        and getattr(held, "_studio_panels_ready", False) is True
        and not getattr(held, "_studio_terminal_proposal_spent", False)
        and not getattr(held, "_studio_terminal_connect_spent", False)
        and type(xid) is int
        and 3 < xid <= 0x1FFFFFFF
        and type(deadline) in (int, float)
        and monotonic() < deadline <= witness._deadline
    )
    if (
        type(expected_pty) is not str
        or re.fullmatch(r"pty[A-Za-z0-9_-]{1,200}", expected_pty) is None
    ):
        raise TerminalMovementUnavailable(
            "stock-terminal-prepared-identity-unavailable"
        )
    held._live()
    master, root = clicks._foreground.master, clicks._root
    # Validate the independent fixture scope before the first irreversible step.
    foreground_invitation._review_scope(
        master, held, workspace, project, root, deadline
    )
    action = plan.broker_action(TerminalStep.ATTACH)

    def current():
        held._live()
        _require(
            clicks._foreground.process is held._process
            and witness._phase == "original"
            and ax._original_session_url(
                witness._binding._url, clicks._origin, clicks._root
            )
            == witness._original
        )
        witness._current()
        with witness._binding._observation(deadline=deadline) as read:
            witness._check_root(read)
        witness._current()
        held._live()

    current()
    held._studio_terminal_proposal_spent = True
    try:
        delivered = clicks.terminal_attachment(
            action.point, window=xid, deadline=deadline
        )
        _require(
            type(delivered) is RoutedClick
            and type(delivered.target) is Target
            and (delivered.target.pid, delivered.target.window)
            == (clicks._tab._child.pid, xid)
            and (delivered.target.root_x, delivered.target.root_y) == action.point
        )
        current()
        foreground_invitation.review_terminal_connection(
            master,
            held,
            workspace=workspace,
            project=project,
            root=root,
            pty_id=expected_pty,
            deadline=deadline,
        )
        current()
    except BaseException:
        witness._phase = "closed"
        raise


def observe_popup_fit(witness, plan):
    """Read the same popup and the local fit notice after a separately proved move.

    Call after `observe_popout`. Keep the dock's independently checked resize
    and the native size comparison separate. This is neither a resize command
    nor evidence of the exact native attachment.
    """
    _require(
        type(witness) is window._TerminalWindow
        and type(plan) is TerminalMovementPlan
        and witness._browser._binding is witness._tab
    )
    witness.observe_popup_fit(*plan.fit_size)

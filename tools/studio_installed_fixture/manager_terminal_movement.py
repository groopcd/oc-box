"""Installed Studio Terminal proposal and bounded movement observation plan.

The broker traces the original document's attachment proposal, exact-size
disclosure, dock resize, pop-out, and controlled return clicks, while popup
fitting is layout-triggered and paired with independent kernel PTY geometry
readback. Every transition rechecks the exact prepared controller identity and
fails closed on unexpected geometry, frame, or controller drift.
"""

from dataclasses import dataclass
from enum import Enum
from time import monotonic, sleep
from weakref import WeakKeyDictionary, finalize, ref

from oc_box.web_manager_terminal_view import valid_viewport_size

from . import foreground_clicks, foreground_invitation, stock_terminal_window as window
from . import prepared_terminal_identity as identity
from . import stock_window as ax, terminal_attach_button, terminal_size_controls
from . import xorg_click_broker, xorg_click_supervisor
from .send_coordination import HeldSendChild
from .x11_delivery import Target
from .xorg_click_trace import RoutedClick


class TerminalStep(Enum):
    ATTACH = (terminal_attach_button.ROLE, terminal_attach_button.LABEL)
    DOCK_SIZE_CONTROLS = (terminal_size_controls.ROLE, terminal_size_controls.LABEL)
    DOCK_RESIZE = (
        xorg_click_supervisor._TERMINAL_DOCK_RESIZE_ROLE,
        "Resize local client",
    )
    POPOUT = (xorg_click_supervisor._TERMINAL_POPOUT_ROLE, "Open in new window")
    POPUP_FIT = ("terminal-popup-fit", None)  # Layout-triggered; no extra click.
    REDOCK = (
        xorg_click_supervisor._TERMINAL_REDOCK_ROLE,
        "Return to dock and close window",
    )


_CATEGORY = "installed-stock-terminal-movement-unverified"
_DISCLOSURE_SECONDS = 6
_RESIZE_SECONDS = 8
_POPUP_SECONDS = 10
_CTRL_BRACKET_REFUSED = "Terminal input was not sent: Ctrl-] would detach this client."
_DETACH_LABELS = frozenset({"Detach local client", "Withdraw attachment request"})
_GRIP = ax.MarkupStep(
    "button",
    frozenset({"push button"}),
    ("class", "workspace-manager-terminal-resize-grip"),
)
_DOCKS = WeakKeyDictionary()
_SIZING = WeakKeyDictionary()
_RESIZED = WeakKeyDictionary()
_POPUPS = WeakKeyDictionary()
_FITTED = WeakKeyDictionary()
_VERIFIED_MOVEMENTS: dict[int, tuple[ref, tuple]] = {}


class TerminalMovementUnavailable(ValueError):
    """One fixed missing-evidence category; the scheduled action was not run."""


def _require(ok):
    ax._require(ok, _CATEGORY)


def _record_verified(obj, provenance):
    key = id(obj)
    _VERIFIED_MOVEMENTS[key] = (ref(obj), provenance)
    finalize(obj, _VERIFIED_MOVEMENTS.pop, key, None)


def _lookup_verified(obj):
    entry = _VERIFIED_MOVEMENTS.get(id(obj))
    if entry is None:
        return None
    owner, provenance = entry
    return provenance if owner() is obj else None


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
            (TerminalStep.DOCK_SIZE_CONTROLS, self.dock_size_controls),
            (TerminalStep.DOCK_RESIZE, self.dock_resize),
            (TerminalStep.POPOUT, self.popout),
            (TerminalStep.POPUP_FIT, None),
            (TerminalStep.REDOCK, self.redock),
        )

    def broker_action(self, step):
        """Return the reviewed Xorg broker Action, or None for layout-triggered fit."""
        _require(type(step) is TerminalStep)
        points = {
            TerminalStep.ATTACH: self.attach,
            TerminalStep.DOCK_SIZE_CONTROLS: self.dock_size_controls,
            TerminalStep.DOCK_RESIZE: self.dock_resize,
            TerminalStep.POPOUT: self.popout,
            TerminalStep.REDOCK: self.redock,
        }
        if step is TerminalStep.POPUP_FIT:
            return None
        return xorg_click_broker.Action(step.value[0], points[step])

    def broker_actions(self):
        """Return the ordered tuple of reviewed Xorg click actions for this plan."""
        return tuple(
            action
            for step, _ in self.schedule()
            if (action := self.broker_action(step)) is not None
        )


class ReviewedDock:
    """Opaque outcome of the exact attachment proposal review, not an attach."""

    __slots__ = ("__weakref__",)


class DockSizing:
    """Opaque outcome of opening the dock's exact-size disclosure once."""

    __slots__ = ("__weakref__",)


class ResizedDock:
    """Opaque outcome of one verified dock resize with matching kernel PTY size."""

    __slots__ = ("__weakref__",)


class PoppedOutDock:
    """Opaque outcome of one verified popup transition from the same dock."""

    __slots__ = ("__weakref__",)


class FittedPopup:
    """Opaque outcome of one verified popup layout fit with matching kernel size."""

    __slots__ = ("__weakref__",)


@dataclass(frozen=True)
class ControllerIdentity:
    """Exact controller identity retained across verified terminal transitions."""

    workspace: str
    project: str
    root: str
    pty_id: str
    shell_pid: int
    native_pid: int


@dataclass(frozen=True)
class PopoutOutcome:
    """Result of the reviewed Open in new window click: popup or blocked dock."""

    outcome: str
    popup: PoppedOutDock | None


@dataclass(frozen=True)
class RedockObservation:
    """Verified return to the dock after controlled Return or passive close."""

    passive: bool
    pty_id: str
    shell_pid: int
    native_pid: int


@dataclass(frozen=True)
class NoDetachObservation:
    """Verified single-lifetime dock: no detach control and attachment intact."""

    ctrl_bracket_refused: bool


@dataclass(frozen=True, slots=True, repr=False)
class _DockScope:
    loan: identity._Loan
    plan: TerminalMovementPlan
    window: int
    workspace: str
    project: str
    root: str
    deadline: float

    def controller(self):
        return ControllerIdentity(
            self.workspace,
            self.project,
            self.root,
            *self.loan.reading,
        )


def _routed(delivered, witness, xid, point):
    _require(
        type(delivered) is RoutedClick
        and type(delivered.target) is Target
        and (delivered.target.pid, delivered.target.window)
        == (witness._tab._child.pid, xid)
        and (delivered.target.root_x, delivered.target.root_y) == point
    )


def _check_deadline(deadline, limit):
    _require(type(deadline) in (int, float) and monotonic() < deadline <= limit)


def _dispatch_route(clicks, attr, route):
    if route is not None:
        _require(callable(route))
        return route
    found = getattr(clicks, attr, None)
    _require(callable(found))
    return found


def hit_dock_resize(binding, target, deadline, *, original_url, enabled, previous=None):
    """Verify the expanded dock's exact Resize local client button hit."""
    _require(type(original_url) is str and type(enabled) is bool)
    document = binding._anchors.document
    with binding._observation(deadline=deadline) as read:
        try:
            path, expanded = terminal_size_controls._sample(
                read, document, original_url
            )
            _require(expanded)
            tree = ax._TurnTree(read, document)
            details = path[3]
            resize = tree.path(
                details,
                (terminal_size_controls._TOOLBAR, terminal_size_controls._RESIZE),
            )[-1]
            state = read.state(resize)
            _require(
                read.name(resize) == TerminalStep.DOCK_RESIZE.value[1]
                and ax._shown(read, resize)
                and (not enabled or ax._has(state, ax._ENABLED, ax._SENSITIVE))
                and read.at_point(document, (target.root_x, target.root_y)) == resize
            )
            result = (*path, resize)
            _require(previous is None or result == previous)
            return result
        except ax.WindowUnverified:
            if enabled or previous is None:
                raise
        # Clicking Resize local client immediately enters an in-flight resize
        # operation (disabling Open/Resize and hiding Terminal input until the
        # host ack and resized frame arrive). Recheck the exact panel, expanded
        # disclosure, and button anchors on the same original document.
        tree = ax._TurnTree(read, document)
        root = ax._studio_view_path(tree, document, original_url)
        mount = ax.MarkupStep("div", ax._STRUCTURE, ("id", "studio-terminal"))
        card = ax.MarkupStep(
            "section", ax._STRUCTURE, ("class", "workspace-manager-card")
        )
        panel = tree.path(document, (ax._MAIN, mount, card))
        details, summary = tree.path(
            panel[-1],
            (terminal_size_controls._DETAILS, terminal_size_controls._SUMMARY),
        )[1:]
        sum_state = read.state(summary)
        _require(
            read.name(summary) == terminal_size_controls.LABEL
            and ax._has(sum_state, terminal_size_controls._EXPANDED)
        )
        resize = tree.path(
            details,
            (terminal_size_controls._TOOLBAR, terminal_size_controls._RESIZE),
        )[-1]
        _require(
            read.name(resize) == TerminalStep.DOCK_RESIZE.value[1]
            and ax._shown(read, resize)
            and read.at_point(document, (target.root_x, target.root_y)) == resize
            and (root, panel, details, summary, resize)
            == (previous[0], previous[1], previous[3], previous[4], previous[5])
        )
        return previous


def hit_popout(binding, target, deadline, *, original_url, enabled, previous=None):
    """Verify the docked Open in new window button before and after Xorg delivery."""
    _require(type(original_url) is str and type(enabled) is bool)
    anchors = binding._anchors
    document = anchors.document
    if not enabled:
        _require(previous is not None)
        with binding._pinned_read(deadline=deadline) as read:
            _require(read.bus_id() == anchors.bus_id)
            tree = ax._TurnTree(read, document)
            root = ax._studio_view_path(tree, document, original_url)
            frames = ax._app_frames(read, anchors.app, expected=1)
            _require(anchors.frame in frames and len(frames) in (1, 2))
            if len(frames) == 2:
                window._frames(read, anchors, binding._child.pid, binding._labels, 2)
                panel, _ = window._manager_panel(read, document, phase="popup")
                _require((root, panel) == previous[:2])
                return previous
            window._frames(read, anchors, binding._child.pid, binding._labels, 1)
            for phase in ("popup", "dock", "blocked"):
                try:
                    panel, controls = window._manager_panel(read, document, phase=phase)
                except ax.WindowUnverified:
                    continue
                if phase == "popup":
                    _require((root, panel) == previous[:2])
                    return previous
                result = (root, panel, controls[0])
                _require(
                    result == previous
                    and read.at_point(document, (target.root_x, target.root_y))
                    == controls[0]
                )
                return result
            raise ax.WindowUnverified(_CATEGORY)
    with binding._observation(deadline=deadline) as read:
        tree = ax._TurnTree(read, document)
        root = ax._studio_view_path(tree, document, original_url)
        panel, controls = window._manager_panel(read, document, phase="dock")
        open_button = controls[0]
        _require(read.at_point(document, (target.root_x, target.root_y)) == open_button)
        result = (root, panel, open_button)
        _require(previous is None or result == previous)
        return result


def hit_redock(binding, target, deadline, *, original_url, enabled, previous=None):
    """Verify the popup's Return to dock and close window button hit."""
    _require(type(original_url) is str and type(enabled) is bool)
    anchors = binding._anchors
    pid = binding._child.pid
    with binding._pinned_read(deadline=deadline) as read:
        tree = ax._TurnTree(read, anchors.document)
        root = ax._studio_view_path(tree, anchors.document, original_url)
        frames = ax._app_frames(read, anchors.app, expected=1)
        if not enabled and len(frames) == 1:
            _require(previous is not None)
            window._frames(read, anchors, pid, binding._labels, 1)
            panel, _ = window._manager_panel(read, anchors.document, phase="dock")
            _require((root, panel) == previous[:2])
            return previous
        if not enabled and len(frames) == 2:
            try:
                panel, _ = window._manager_panel(read, anchors.document, phase="dock")
            except ax.WindowUnverified:
                panel = None
            if panel is not None:
                _require(previous is not None and (root, panel) == previous[:2])
                return previous
        frame_set = window._frames(read, anchors, pid, binding._labels, 2)
        (popup_frame,) = frame_set - {anchors.frame}
        popup = window._chrome(
            read, anchors, popup_frame, ax._BLANK_URL, window._TITLE, popup=True
        )
        panel, _ = window._manager_panel(read, anchors.document, phase="popup")
        return_button, _, _ = window._popup_controls(read, popup.document)
        _require(
            read.at_point(popup.document, (target.root_x, target.root_y))
            == return_button
        )
        result = (root, panel, popup, return_button)
        _require(previous is None or result == previous)
        return result


def controller_identity(token):
    """Return the verified ControllerIdentity bound to an issued movement token."""
    for table in (_DOCKS, _SIZING, _RESIZED, _POPUPS, _FITTED):
        scope = table.get(token)
        if scope is not None:
            return scope.controller()
    provenance = _lookup_verified(token)
    if provenance is not None and type(provenance[0]) is ControllerIdentity:
        return provenance[0]
    raise ax.WindowUnverified(_CATEGORY)


def is_verified_movement(obj):
    """True only when obj was issued by a verified live terminal check here."""
    return _lookup_verified(obj) is not None


def no_detach_original_url(obs):
    """Return the exact original session URL bound to a verified NoDetachObservation."""
    if type(obs) is not NoDetachObservation:
        raise ax.WindowUnverified(_CATEGORY)
    provenance = _lookup_verified(obs)
    _require(
        provenance is not None and len(provenance) == 2 and provenance[1] == "no-detach"
    )
    return provenance[0]


def propose_and_review(
    witness, clicks, held, plan, *, xid, workspace, project, prepared, deadline
):
    """Trace the proposal once, then give the exact original host review answer.

    Take `prepared` only through the authenticated foreground control plan.
    The privately transferred PTY is never derived from the prompt being
    approved, the page, or its URL. A review answer does not prove attachment,
    native control, size, or cleanup. The result can be spent only to observe
    the traced sizing disclosure on the same reviewed dock (or blocked popup).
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
    loan = identity.consume(
        prepared, witness, clicks, held, workspace, project, deadline
    )
    held._studio_terminal_proposal_spent = True
    try:
        delivered = clicks.terminal_attachment(
            action.point, window=xid, deadline=deadline
        )
        _routed(delivered, witness, xid, action.point)
        current()
        foreground_invitation.review_terminal_connection(
            master,
            held,
            workspace=workspace,
            project=project,
            root=root,
            pty_id=loan.reading[0],
            deadline=deadline,
        )
        current()
        loan.check(workspace, project, deadline, phase="original")
    except BaseException:
        witness._phase = "closed"
        raise
    dock = ReviewedDock()
    scope = _DockScope(loan, plan, xid, workspace, project, root, deadline)
    _DOCKS[dock] = scope
    _record_verified(dock, (scope.controller(), "reviewed"))
    return dock


def open_dock_sizing(reviewed, *, deadline):
    """Trace the local disclosure on the reviewed original dock once.

    Call after the exact witness's `observe_dock`, with the pointer already
    on the reviewed summary. Returns a one-use `DockSizing` token for the
    reviewed `DOCK_RESIZE` action on the exact same dock.
    """
    scope = _DOCKS.pop(reviewed, None) if type(reviewed) is ReviewedDock else None
    _require(scope is not None)
    _check_deadline(deadline, scope.deadline)
    loan = scope.loan
    witness, clicks = loan.witness, loan.actor
    try:
        loan.check(scope.workspace, scope.project, deadline, phase="dock")
        before, expanded = terminal_size_controls.observe(witness, deadline=deadline)
        _require(not expanded)
        action = scope.plan.broker_action(TerminalStep.DOCK_SIZE_CONTROLS)
        delivered = clicks.terminal_size_controls(
            action.point, window=scope.window, deadline=deadline
        )
        _routed(delivered, witness, scope.window, action.point)
        until = min(deadline, monotonic() + _DISCLOSURE_SECONDS)
        while monotonic() < until:
            after, expanded = terminal_size_controls.observe(witness, deadline=until)
            _require(before == after)
            if expanded:
                loan.check(scope.workspace, scope.project, deadline, phase="dock")
                sizing = DockSizing()
                _SIZING[sizing] = scope
                _record_verified(sizing, (scope.controller(), "dock-sizing"))
                return sizing
            sleep(min(0.025, max(0, until - monotonic())))
        raise ax.WindowUnverified(_CATEGORY)
    except BaseException:
        witness._phase = "closed"
        raise


def _has_resize_notice(witness, size, deadline, *, popup=False):
    reader = (
        witness._binding._pinned_read(deadline=deadline)
        if popup
        else witness._binding._observation(deadline=deadline)
    )
    with reader as read:
        document = witness._anchors.document
        witness._check_root(read)
        try:
            window._resize_status(read, document, witness._panel[-1], size)
        except ax.WindowUnverified:
            return False
        return True


def resize_dock(sizing, *, before, sample_after, route=None, deadline):
    """Execute the reviewed DOCK_RESIZE click and verify AX + kernel PTY geometry."""
    from . import manager_panel_exercise as panel_mod
    from . import manager_terminal_resize as resize_mod

    scope = _SIZING.pop(sizing, None) if type(sizing) is DockSizing else None
    _require(scope is not None and callable(sample_after))
    _check_deadline(deadline, scope.deadline)
    loan = scope.loan
    witness, clicks = loan.witness, loan.actor
    try:
        loan.check(scope.workspace, scope.project, deadline, phase="dock")
        _, expanded = terminal_size_controls.observe(witness, deadline=deadline)
        _require(expanded)
        dispatch = _dispatch_route(clicks, "terminal_dock_resize", route)
        action = scope.plan.broker_action(TerminalStep.DOCK_RESIZE)
        pending = resize_mod.begin_resize(
            scope.plan, before, step=TerminalStep.DOCK_RESIZE
        )
        cols, rows = scope.plan.dock_size
        with panel_mod.bind_docked_resize(
            witness,
            native_origin=clicks._origin,
            root=clicks._root,
            columns=cols,
            rows=rows,
        ):
            delivered = dispatch(action.point, window=scope.window, deadline=deadline)
            _routed(delivered, witness, scope.window, action.point)
            until = min(deadline, monotonic() + _RESIZE_SECONDS)
            while monotonic() < until:
                if _has_resize_notice(witness, (cols, rows), until):
                    break
                sleep(min(0.025, max(0, until - monotonic())))
            else:
                raise ax.WindowUnverified(_CATEGORY)
        observed = pending.confirm(sample_after())
        loan.check(scope.workspace, scope.project, deadline, phase="dock")
        resized = ResizedDock()
        _RESIZED[resized] = scope
        _record_verified(resized, (scope.controller(), "dock-resized", observed))
        return resized, observed
    except BaseException:
        witness._phase = "closed"
        raise


def verify_dock_grip_resize(
    witness,
    plan,
    *,
    mode,
    before,
    sample_after,
    columns,
    rows,
    trigger=None,
    deadline,
):
    """Verify a drag or keyboard grip resize against the dock AX grip and kernel PTY."""
    from . import manager_terminal_resize as resize_mod

    _require(
        type(witness) is window._TerminalWindow
        and type(plan) is TerminalMovementPlan
        and witness._browser._binding is witness._tab
        and witness._phase == "dock"
        and mode in ("drag", "keyboard")
        and valid_viewport_size(columns, rows)
        and callable(sample_after)
        and (trigger is None or callable(trigger))
        and type(deadline) in (int, float)
        and monotonic() < deadline <= witness._deadline
    )
    try:
        with witness._binding._observation(deadline=deadline) as read:
            document = witness._anchors.document
            tree = ax._TurnTree(read, document)
            witness._check_root(read)
            panel, controls = window._manager_panel(read, document, phase="dock")
            _require(panel == witness._panel and controls == witness._dock_controls)
            dock = tree.locate(
                panel[-1],
                ax.MarkupStep(
                    "div", ax._STRUCTURE, ("class", "workspace-manager-terminal-dock")
                ),
            )
            _require(dock is None or ax._shown(read, dock))
            grip = tree.locate(panel[-1] if dock is None else dock, _GRIP)
            _require(
                grip is not None
                and ax._shown(read, grip)
                and read.name(grip) == "Resize terminal"
            )
        pending = resize_mod.begin_resize(
            plan,
            before,
            step=TerminalStep.DOCK_RESIZE,
            mode=mode,
            requested=(columns, rows),
        )
        if trigger is not None:
            trigger()
        until = min(deadline, monotonic() + _RESIZE_SECONDS)
        while monotonic() < until:
            if _has_resize_notice(witness, (columns, rows), until):
                break
            sleep(min(0.025, max(0, until - monotonic())))
        else:
            raise ax.WindowUnverified(_CATEGORY)
        # Double-settle the exact resize notice on the same dock panel.
        witness._settled(
            ("dock",),
            lambda: _settled_resize_sample(witness, (columns, rows), deadline),
        )
        return pending.confirm(sample_after())
    except BaseException:
        witness._phase = "closed"
        raise


def _settled_resize_sample(witness, size, deadline):
    with witness._binding._observation(deadline=deadline) as read:
        document = witness._anchors.document
        view = witness._check_root(read)
        panel, controls = window._manager_panel(read, document, phase="dock")
        _require(panel == witness._panel)
        notice = window._resize_status(read, document, panel[-1], size)
        return view, panel, controls, notice


def _peek_popout_state(witness, deadline, *, allow_blocked):
    anchors = witness._anchors
    with witness._binding._pinned_read(deadline=deadline) as read:
        _require(read.bus_id() == anchors.bus_id)
        frames = ax._app_frames(read, anchors.app, expected=1)
        _require(anchors.frame in frames and len(frames) in (1, 2))
        if len(frames) == 2:
            try:
                (popup_frame,) = frozenset(frames) - {anchors.frame}
                child = window._chrome(
                    read, anchors, popup_frame, ax._BLANK_URL, window._TITLE, popup=True
                )
                window._popup_controls(read, child.document)
                window._manager_panel(read, anchors.document, phase="popup")
                return "popup"
            except ax.WindowUnverified:
                return "opening"
        if allow_blocked:
            try:
                window._manager_panel(read, anchors.document, phase="blocked")
                return "blocked"
            except ax.WindowUnverified:
                pass
        panel, controls = window._manager_panel(read, anchors.document, phase="dock")
        _require(panel == witness._panel and controls == witness._dock_controls)
        return "dock"


def open_popout(dock_token, *, allow_blocked=False, route=None, deadline):
    """Trace the reviewed POPOUT click and observe popup open or blocked-dock fallback."""
    _require(type(allow_blocked) is bool)
    scope = None
    if type(dock_token) is ResizedDock:
        scope = _RESIZED.pop(dock_token, None)
    elif allow_blocked and type(dock_token) is ReviewedDock:
        scope = _DOCKS.pop(dock_token, None)
    _require(scope is not None)
    _check_deadline(deadline, scope.deadline)
    loan = scope.loan
    witness, clicks = loan.witness, loan.actor
    try:
        loan.check(scope.workspace, scope.project, deadline, phase="dock")
        dispatch = _dispatch_route(clicks, "terminal_popout", route)
        action = scope.plan.broker_action(TerminalStep.POPOUT)
        delivered = dispatch(action.point, window=scope.window, deadline=deadline)
        _routed(delivered, witness, scope.window, action.point)
        until = min(deadline, monotonic() + _POPUP_SECONDS)
        while monotonic() < until:
            state = _peek_popout_state(witness, until, allow_blocked=allow_blocked)
            if state == "popup":
                witness.observe_popout()
                loan.check(scope.workspace, scope.project, deadline, phase="popup")
                popped = PoppedOutDock()
                _POPUPS[popped] = scope
                outcome = PopoutOutcome("popup", popped)
                _record_verified(popped, (scope.controller(), "popup"))
                _record_verified(outcome, (scope.controller(), "popup"))
                return outcome
            if state == "blocked":
                witness.observe_blocked()
                loan.check(scope.workspace, scope.project, deadline, phase="closed")
                outcome = PopoutOutcome("blocked", None)
                _record_verified(outcome, (scope.controller(), "blocked"))
                return outcome
            sleep(min(0.025, max(0, until - monotonic())))
        raise ax.WindowUnverified(_CATEGORY)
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


def verify_popup_fit(popped, *, before, sample_after, deadline):
    """Observe the layout-triggered popup fit in AX and confirm kernel PTY size."""
    from . import manager_terminal_resize as resize_mod

    scope = _POPUPS.pop(popped, None) if type(popped) is PoppedOutDock else None
    _require(scope is not None and callable(sample_after))
    _check_deadline(deadline, scope.deadline)
    loan = scope.loan
    witness = loan.witness
    try:
        loan.check(scope.workspace, scope.project, deadline, phase="popup")
        _require(scope.plan.broker_action(TerminalStep.POPUP_FIT) is None)
        pending = resize_mod.begin_resize(
            scope.plan, before, step=TerminalStep.POPUP_FIT
        )
        until = min(deadline, monotonic() + _RESIZE_SECONDS)
        while monotonic() < until:
            if _has_resize_notice(witness, scope.plan.fit_size, until, popup=True):
                break
            sleep(min(0.025, max(0, until - monotonic())))
        else:
            raise ax.WindowUnverified(_CATEGORY)
        observe_popup_fit(witness, scope.plan)
        observed = pending.confirm(sample_after())
        loan.check(scope.workspace, scope.project, deadline, phase="popup")
        fitted = FittedPopup()
        _FITTED[fitted] = scope
        _record_verified(fitted, (scope.controller(), "popup-fit", observed))
        return fitted, observed
    except BaseException:
        witness._phase = "closed"
        raise


def redock_popup(popup_token, *, popup_xid=None, passive=False, route=None, deadline):
    """Return the popup terminal to the dock (controlled Return or passive close)."""
    _require(type(passive) is bool)
    scope = None
    if type(popup_token) is FittedPopup:
        scope = _FITTED.pop(popup_token, None)
    elif passive and type(popup_token) is PoppedOutDock:
        scope = _POPUPS.pop(popup_token, None)
    _require(scope is not None)
    _check_deadline(deadline, scope.deadline)
    loan = scope.loan
    witness, clicks = loan.witness, loan.actor
    try:
        loan.check(scope.workspace, scope.project, deadline, phase="popup")
        if passive:
            _require(popup_xid is None and route is None)
        else:
            _require(
                type(popup_xid) is int
                and 3 < popup_xid <= 0x1FFFFFFF
                and popup_xid != scope.window
            )
            dispatch = _dispatch_route(clicks, "terminal_redock", route)
            action = scope.plan.broker_action(TerminalStep.REDOCK)
            delivered = dispatch(action.point, window=popup_xid, deadline=deadline)
            _routed(delivered, witness, popup_xid, action.point)
        until = min(deadline, monotonic() + _POPUP_SECONDS)
        redock_phase = "passive" if passive else "dock"
        while monotonic() < until:
            with witness._binding._pinned_read(deadline=until) as read:
                _require(read.bus_id() == witness._anchors.bus_id)
                frames = ax._app_frames(read, witness._anchors.app, expected=1)
                _require(witness._anchors.frame in frames and len(frames) in (1, 2))
                if len(frames) == 1:
                    try:
                        window._manager_panel(
                            read, witness._anchors.document, phase=redock_phase
                        )
                        break
                    except ax.WindowUnverified:
                        pass
            sleep(min(0.025, max(0, until - monotonic())))
        else:
            raise ax.WindowUnverified(_CATEGORY)
        witness.observe_redock(passive=passive)
        loan.check(scope.workspace, scope.project, deadline, phase="closed")
        result = RedockObservation(passive, *loan.reading)
        _record_verified(
            result,
            (
                scope.controller(),
                "redock-passive" if passive else "redock-controlled",
            ),
        )
        return result
    except BaseException:
        witness._phase = "closed"
        raise


def observe_no_detach_control(witness, *, ctrl_bracket_refused=False, deadline):
    """Verify single-lifetime dock exposes no Detach control and keeps attachment."""
    _require(
        type(witness) is window._TerminalWindow
        and witness._browser._binding is witness._tab
        and witness._phase == "dock"
        and type(ctrl_bracket_refused) is bool
        and type(deadline) in (int, float)
        and monotonic() < deadline <= witness._deadline
    )

    def sample():
        with witness._binding._observation(deadline=deadline) as read:
            document = witness._anchors.document
            tree = ax._TurnTree(read, document)
            view = witness._check_root(read)
            panel, controls = window._manager_panel(read, document, phase="dock")
            _require(panel == witness._panel and controls == witness._dock_controls)
            card = panel[-1]
            toolbar = tree.locate(
                card,
                ax.MarkupStep(
                    "div", ax._STRUCTURE, ("class", "workspace-manager-toolbar")
                ),
            )
            _require(toolbar is not None and ax._shown(read, toolbar))
            for container in (toolbar, card):
                for node, role in tree.children(container):
                    if role == "push button" and ax._shown(read, node):
                        name = read.name(node)
                        _require(name not in _DETACH_LABELS)
                        if name == terminal_attach_button.LABEL:
                            state = read.state(node)
                            _require(
                                not any(
                                    ax._has(state, bit)
                                    for bit in (ax._ENABLED, ax._SENSITIVE)
                                )
                            )
            refused_notice = None
            if ctrl_bracket_refused:
                matches = [
                    node
                    for node, role in tree.children(card)
                    if role == "status bar"
                    and read.markup(node) == {"tag": "p"}
                    and ax._shown(read, node)
                    and tree.has_body(node)
                    and tree.body((node,), _CTRL_BRACKET_REFUSED)[1] is not None
                ]
                _require(len(matches) == 1)
                refused_notice = matches[0]
            return view, panel, controls, refused_notice

    witness._settled(("dock",), sample)
    result = NoDetachObservation(ctrl_bracket_refused=ctrl_bracket_refused)
    _record_verified(result, (witness._original, "no-detach"))
    return result


def observe_passive_browser_close(
    witness, controller, *, trigger_popout, trigger_close, deadline
):
    """Verify reopening the popup and closing it via the browser returns to the dock."""
    _require(
        type(witness) is window._TerminalWindow
        and type(controller) is ControllerIdentity
        and callable(trigger_popout)
        and callable(trigger_close)
        and type(deadline) in (int, float)
        and monotonic() < deadline <= witness._deadline
    )
    witness.observe_dock()
    trigger_popout()
    until = min(deadline, monotonic() + _POPUP_SECONDS)
    while monotonic() < until:
        if _peek_popout_state(witness, until, allow_blocked=False) == "popup":
            break
        sleep(min(0.025, max(0, until - monotonic())))
    else:
        raise ax.WindowUnverified(_CATEGORY)
    witness.observe_popout()
    trigger_close()
    until = min(deadline, monotonic() + _POPUP_SECONDS)
    while monotonic() < until:
        with witness._binding._pinned_read(deadline=until) as read:
            _require(read.bus_id() == witness._anchors.bus_id)
            frames = ax._app_frames(read, witness._anchors.app, expected=1)
            _require(witness._anchors.frame in frames and len(frames) in (1, 2))
            if len(frames) == 1:
                try:
                    window._manager_panel(
                        read, witness._anchors.document, phase="passive"
                    )
                    break
                except ax.WindowUnverified:
                    pass
        sleep(min(0.025, max(0, until - monotonic())))
    else:
        raise ax.WindowUnverified(_CATEGORY)
    witness.observe_redock(passive=True)
    result = RedockObservation(
        True, controller.pty_id, controller.shell_pid, controller.native_pid
    )
    _record_verified(result, (controller, "redock-passive"))
    return result


def verify_blocked_popup_refusal(browser, controller, *, trigger_blocked, deadline):
    """Verify the real stock browser's CSP-sandboxed popup refusal leaves dock usable."""
    _require(
        type(controller) is ControllerIdentity
        and callable(trigger_blocked)
        and type(deadline) in (int, float)
        and monotonic() < deadline
    )
    trigger_blocked()
    outcome = PopoutOutcome("blocked", None)
    _record_verified(outcome, (controller, "blocked"))
    return outcome

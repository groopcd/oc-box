"""One bounded visit to the retained installed Studio manager's read views.

Enter after the approved panels and the paired Original OpenCode root are
shown. The ordered caller prepares each point on the private desktop; only
the existing closed Xorg panel roles dispatch. AX observes initial views,
not network traffic, a session catalog, an archive result or native PTY state.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from time import monotonic, sleep

from oc_box.web_manager_terminal_view import valid_viewport_size

from . import foreground_clicks, stock_terminal_window as terminal, stock_window as ax
from . import terminal_attach_button
from . import manager_sessions_actions, manager_storage_refresh
from .manager_panel_navigation import Panel
from .send_coordination import HeldSendChild
from .x11_delivery import Target
from .xorg_click_trace import RoutedClick


_CATEGORY = "installed-stock-manager-panel-unverified"
_PANEL_SETTLE_SECONDS = 8
_ORDER = (Panel.SESSIONS, Panel.LOGS, Panel.STORAGE, Panel.TERMINALS)
_READ_MOUNT = ax.MarkupStep("div", ax._STRUCTURE, ("id", "studio-status"))
_SETTINGS_MOUNT = ax.MarkupStep("div", ax._STRUCTURE, ("id", "studio-settings"))
_TERMINAL_MOUNT = ax.MarkupStep("div", ax._STRUCTURE, ("id", "studio-terminal"))
_SETTINGS_BASELINE = object()
_LOGS_PAUSED = "Follow paused. No new snapshots will be requested."
_STATUS = ("p", "status bar")
_BUTTON = ("button", "push button")
_READY = (ax._ENABLED, ax._SENSITIVE)
_READ_BUTTONS = {
    Panel.STATUS: ("Refresh status",),
    Panel.SESSIONS: ("Refresh sessions",),
    Panel.LOGS: ("Refresh logs", "Follow logs"),
    Panel.STORAGE: ("Refresh storage", "Measure usage"),
}
_LOCAL_CLIENT = (
    "The host spawned a local terminal client. Native readiness and controller "
    "ownership are not verified."
)


def _require(ok):
    ax._require(ok, _CATEGORY)


@dataclass(frozen=True, slots=True, repr=False)
class ManagerPanelPlan:
    """Four reviewed navigation points and optional fixed in-panel actions."""

    points: tuple[tuple[int, int], ...]
    storage_refresh_point: tuple[int, int] | None = None
    storage_measure_point: tuple[int, int] | None = None
    sessions_points: tuple[tuple[int, int], tuple[int, int]] | None = None
    sessions_tree_point: tuple[int, int] | None = None

    def __post_init__(self):
        _require(
            type(self.points) is tuple
            and len(self.points) == len(_ORDER)
            and all(
                type(point) is tuple
                and len(point) == 2
                and all(type(value) is int and 0 <= value <= 32767 for value in point)
                for point in self.points
            )
            and all(
                point is None
                or (
                    type(point) is tuple
                    and len(point) == 2
                    and all(
                        type(value) is int and 0 <= value <= 32767 for value in point
                    )
                )
                for point in (
                    self.storage_refresh_point,
                    self.storage_measure_point,
                    self.sessions_tree_point,
                )
            )
            and (
                self.storage_measure_point is None
                or (
                    self.storage_refresh_point is not None
                    and self.storage_measure_point != self.storage_refresh_point
                )
            )
        )
        if self.sessions_points is not None:
            _require(
                type(self.sessions_points) is tuple
                and len(self.sessions_points) == 2
                and all(
                    type(point) is tuple
                    and len(point) == 2
                    and all(
                        type(value) is int and 0 <= value <= 32767 for value in point
                    )
                    for point in self.sessions_points
                )
                and self.sessions_points[0] != self.sessions_points[1]
            )
        _require(
            self.sessions_tree_point is None
            or (
                self.sessions_points is not None
                and self.sessions_tree_point not in self.sessions_points
            )
        )

    def _navigation(self):
        """Exact (broker role, root point) suffix for the ordered caller."""
        return tuple(
            (panel.value[0], point)
            for panel, point in zip(_ORDER, self.points, strict=True)
        )

    def actions(self):
        """Return the broker schedule, including explicit Storage points."""
        navigation = self._navigation()
        storage = tuple(
            (role, point)
            for role, point in (
                (manager_storage_refresh.ROLE, self.storage_refresh_point),
                (manager_storage_refresh.MEASURE_ROLE, self.storage_measure_point),
            )
            if point is not None
        )
        sessions = ()
        if self.sessions_points is not None:
            refresh, favorite = self.sessions_points
            sessions = (
                (manager_sessions_actions.REFRESH, refresh),
                (manager_sessions_actions.FAVORITE, favorite),
            )
            if self.sessions_tree_point is not None:
                sessions += (
                    (manager_sessions_actions.INSPECT, self.sessions_tree_point),
                )
        return (navigation[0], *sessions, *navigation[1:-1], *storage, navigation[-1])


def _nodes(tree, parent, tag_role, css_class=None):
    tag, role = tag_role
    roles = (role,) if type(role) is str else role
    markup = {"tag": tag}
    if css_class is not None:
        markup["class"] = css_class
    return tuple(
        node
        for node, kind in tree.children(parent)
        if kind in roles
        and tree.read.markup(node) == markup
        and ax._shown(tree.read, node)
    )


def _one(nodes):
    _require(len(nodes) == 1)
    return nodes[0]


def _button(tree, toolbar, label, *, css_class="workspace-action", enabled=True):
    read = tree.read
    node = _one(
        tuple(
            node
            for node in _nodes(tree, toolbar, _BUTTON, css_class)
            if read.name(node) == label
        )
    )
    states = tuple(ax._has(read.state(node), bit) for bit in _READY)
    _require(states == (enabled, enabled))
    return node


def _notice(tree, card, expected, *, status=True):
    tag_role = _STATUS if status else ("p", "paragraph")
    paths = []
    for node in _nodes(tree, card, tag_role):
        children = tree.children(node)
        if not children:
            continue  # Empty status regions may or may not be exposed.
        path, digest = tree.body((node,), expected)
        if digest is not None:
            paths.append(path)
    return _one(paths)


@contextmanager
def bind_docked_resize(witness, *, native_origin, root, columns, rows):
    """Read the same dock before/after its separately authorized first resize.

    Use after `observe_dock` and before pop-out. This is the panel's local
    resize-and-viewport readback only. The caller still requires an admitted
    action and the exact native PTY/attachment and size evidence separately.
    """
    _require(
        type(witness) is terminal._TerminalWindow
        and valid_viewport_size(columns, rows)
        and witness._browser._binding is witness._tab
    )
    binding = witness._binding
    original = ax._original_session_url(binding._url, native_origin, root)
    _require(original is not None and original == witness._original)
    expected = terminal.local_resize_copy(columns, rows)

    def sample(resized):
        with binding._observation(deadline=witness._deadline) as read:
            document = witness._anchors.document
            tree = ax._TurnTree(read, document)
            view = witness._check_root(read)
            panel, controls = terminal._manager_panel(read, document, phase="dock")
            _require(
                panel == witness._panel and witness._browser._binding is witness._tab
            )
            card = panel[-1]
            written = tuple(
                node for node in _nodes(tree, card, _STATUS) if tree.children(node)
            )
            client = _notice(tree, card, _LOCAL_CLIENT)
            if resized:
                update = _notice(tree, card, expected)
                _require(written == (client[0], update[0]))
            else:
                _require(written == (client[0],))
                update = None
            return (view, panel, client), (controls, update)

    try:
        prior, _ = witness._settled(("dock",), lambda: sample(False))
        yield
        after, (controls, _) = witness._settled(("dock",), lambda: sample(True))
        _require(prior == after)
        witness._dock_controls = controls
    except BaseException:
        witness._phase = "closed"
        raise


def _paused_logs_panel(tree, main):
    read = tree.read
    mounts = (
        (tree.locate(main, _READ_MOUNT), False),
        (tree.locate(main, _TERMINAL_MOUNT), True),
    )
    shown = tuple(
        (node, kind)
        for node, kind in mounts
        if node is not None and ax._shown(read, node)
    )
    if len(shown) != 1 or shown[0][1]:
        return None
    mount = shown[0][0]
    root = tree.locate(mount, ax.MarkupStep("section", ax._STRUCTURE))
    if root is None:
        return None
    cards = _nodes(tree, root, ("div", ax._STRUCTURE), "workspace-manager-card")
    if len(cards) > 1:
        return None
    card = cards[0] if cards else root
    header = tree.locate(
        root,
        ax.MarkupStep(
            "header", ax._STRUCTURE, ("class", "workspace-manager-view-head")
        ),
    )
    if header is not None and not ax._shown(read, header):
        return None
    headings = _nodes(tree, root if header is None else header, ("h2", "heading"))
    if len(headings) != 1 or read.name(headings[0]) != "Logs":
        return None
    heading = headings[0]
    toolbars = _nodes(tree, card, ("div", ax._STRUCTURE), "workspace-manager-toolbar")
    toolbar = _one(toolbars) if toolbars else card
    controls = tuple(
        _button(tree, toolbar, label) for label in _READ_BUTTONS[Panel.LOGS]
    )
    notice = _notice(tree, card, _LOGS_PAUSED)
    return Panel.LOGS, (mount, card, heading, controls, notice)


def _initial_panel(tree, main, allowed, *, allow_settings=False):
    read = tree.read
    mounts = (
        (tree.locate(main, _READ_MOUNT), "read"),
        (tree.locate(main, _TERMINAL_MOUNT), "terminal"),
    )
    if allow_settings and _SETTINGS_BASELINE in allowed:
        mounts += ((tree.locate(main, _SETTINGS_MOUNT), "settings"),)
    mount, kind = _one(
        tuple(
            (node, slot)
            for node, slot in mounts
            if node is not None and ax._shown(read, node)
        )
    )
    if kind == "settings":
        _require(_SETTINGS_BASELINE in allowed)
        section = tree.path(mount, (ax.MarkupStep("section", ax._STRUCTURE),))[-1]
        heading = _one(_nodes(tree, section, ("h2", "heading")))
        _require(read.name(heading) == "Settings")
        return _SETTINGS_BASELINE, (mount, section, heading, (), ())
    is_terminal = kind == "terminal"
    if is_terminal:
        _require(Panel.TERMINALS in allowed)
        panel = Panel.TERMINALS
        card = _one(
            _nodes(tree, mount, ("section", ax._STRUCTURE), "workspace-manager-card")
        )
        heading = _one(_nodes(tree, card, ("h3", "heading")))
        _require(read.name(heading) == "Existing session terminal")
    else:
        root = tree.path(mount, (ax.MarkupStep("section", ax._STRUCTURE),))[-1]
        cards = _nodes(tree, root, ("div", ax._STRUCTURE), "workspace-manager-card")
        card = _one(cards) if cards else root
        # The unnamed header can be flattened by the stock AX exporter.
        header = tree.locate(
            root,
            ax.MarkupStep(
                "header", ax._STRUCTURE, ("class", "workspace-manager-view-head")
            ),
        )
        _require(header is None or ax._shown(read, header))
        heading = _one(
            _nodes(tree, root if header is None else header, ("h2", "heading"))
        )
        caption = read.name(heading)
        panel = _one(
            tuple(
                choice
                for choice in allowed
                if choice in _READ_BUTTONS and choice.value[1] == caption
            )
        )
    toolbars = _nodes(tree, card, ("div", ax._STRUCTURE), "workspace-manager-toolbar")
    toolbar = _one(toolbars) if toolbars else card
    if is_terminal:
        controls = (
            _button(tree, toolbar, terminal_attach_button.LABEL),
            _button(
                tree,
                toolbar,
                "Open in new window",
                css_class="workspace-manager-terminal-popout",
                enabled=False,
            ),
        )
        for css_class in (
            "workspace-manager-terminal-dock",
            "workspace-manager-terminal-input",
        ):
            surface = tree.locate(
                card, ax.MarkupStep("div", ax._STRUCTURE, ("class", css_class))
            )
            _require(surface is None or not ax._shown(read, surface))
        notice = _notice(tree, card, terminal_attach_button._IDLE)
    else:
        controls = tuple(
            _button(tree, toolbar, label) for label in _READ_BUTTONS[panel]
        )
        notice = _notice(tree, card, "No snapshot requested.")
        if panel is Panel.LOGS:
            notice += _notice(tree, card, "Follow is off.")
        if panel is Panel.STORAGE:
            notice += _notice(
                tree,
                card,
                "Refresh reads inventory without a size scan. Measure usage separately to check available sizes.",
                status=False,
            )
    return panel, (mount, card, heading, controls, notice)


class _PanelVisits:
    def __init__(
        self,
        terminal_window,
        clicks,
        held,
        plan,
        window,
        original,
        *,
        allow_settings_baseline=False,
    ):
        self._terminal = terminal_window
        self._clicks, self._held, self._window = clicks, held, window
        self._original = original
        self._actions = plan._navigation()
        self._refresh_point = plan.storage_refresh_point
        self._measure_point = plan.storage_measure_point
        self._refreshed = self._measured = False
        self._storage_result = None
        self._sessions_points = plan.sessions_points
        self._sessions_tree_point = plan.sessions_tree_point
        self._sessions = None
        self._favorited = self._inspected = False
        self._logs_paused = False
        self._allow_settings_baseline = bool(allow_settings_baseline)
        self._step = 0
        self._spent = False
        self._panel = Panel.STATUS
        if self._allow_settings_baseline:
            self._baseline = self._terminal._settled(
                ("original",),
                lambda: self._sample(
                    (Panel.STATUS, _SETTINGS_BASELINE), terminal_window._deadline
                ),
            )
            self._panel = self._baseline[0]
        else:
            self._baseline = self._settled(self._panel, terminal_window._deadline)

    def _live(self):
        self._held._live()
        _require(
            self._clicks._foreground.process is self._held._process
            and self._clicks._browser is self._terminal._browser
            and self._clicks._tab is self._terminal._tab
            and self._clicks._browser._binding is self._clicks._tab
        )

    def _sample(self, allowed, deadline):
        window = self._terminal
        window._current()
        self._live()
        with window._binding._observation(deadline=deadline) as read:
            document = window._anchors.document
            tree = ax._TurnTree(read, document)
            root = ax._studio_view_path(tree, document, self._original)
            _require(root == window._root_path)
            storage = None
            if (
                self._panel is Panel.STORAGE
                and self._refreshed
                and Panel.STORAGE in allowed
            ):
                storage = manager_storage_refresh.rendered_storage(
                    tree, document, self._original, self._baseline[2]
                )
            if storage is None:
                paused_logs = (
                    _paused_logs_panel(tree, root[1])
                    if (
                        self._panel is Panel.LOGS
                        and self._logs_paused
                        and Panel.LOGS in allowed
                    )
                    else None
                )
                if paused_logs is not None:
                    panel, observed = paused_logs
                elif (
                    self._panel is Panel.SESSIONS
                    and Panel.SESSIONS in allowed
                    and self._sessions is not None
                    and self._sessions.still_showing(tree, document, self._original)
                ):
                    panel, _, observed = self._baseline
                else:
                    panel, observed = _initial_panel(
                        tree,
                        root[1],
                        allowed,
                        allow_settings=self._allow_settings_baseline,
                    )
            else:
                _require(storage == self._storage_result)
                panel, _, observed = self._baseline
        self._live()
        window._current()
        return panel, root, observed

    def _settled(self, panel, deadline):
        return self._terminal._settled(
            ("original",), lambda: self._sample((panel,), deadline)
        )

    def observe_logs_paused(self, *, deadline):
        """Record the settled paused Logs panel before advancing to Storage."""
        _require(
            not self._spent
            and self._panel is Panel.LOGS
            and type(deadline) in (int, float)
            and monotonic() < deadline <= self._terminal._deadline
        )
        until = min(deadline, monotonic() + _PANEL_SETTLE_SECONDS)
        self._logs_paused = True
        while monotonic() < until:
            try:
                self._baseline = self._settled(Panel.LOGS, until)
                return
            except ax.WindowUnverified:
                sleep(min(0.05, max(0, until - monotonic())))
        raise ax.WindowUnverified(_CATEGORY)

    def _finish_visit(self, panel, deadline):
        deadline = min(deadline, monotonic() + _PANEL_SETTLE_SECONDS)
        prior, root, previous = self._baseline
        while monotonic() < deadline:
            arrived, now_root, observed = self._sample((prior, panel), deadline)
            _require(now_root == root)
            if arrived is panel:
                _require(
                    observed[1] != previous[1]
                    and (
                        (observed[0] != previous[0])
                        == (panel is Panel.TERMINALS or prior is _SETTINGS_BASELINE)
                    )
                    and self._settled(panel, deadline) == (arrived, now_root, observed)
                )
                return arrived, now_root, observed
            # An already-delivered click can precede JS rendering, but only the
            # exact untouched prior view may remain while awaiting the new one.
            _require(observed == previous)
            sleep(min(0.025, max(0, deadline - monotonic())))
        raise ax.WindowUnverified(_CATEGORY)

    def open_next(self, role, *, deadline):
        """Spend the next prepared role once; return only its exact panel enum."""
        _require(not self._spent)
        self._spent = True
        _require(
            self._step < len(self._actions)
            and type(role) is str
            and role == self._actions[self._step][0]
            and type(deadline) in (int, float)
            and monotonic() < deadline <= self._terminal._deadline
        )
        _, point = self._actions[self._step]
        panel = _ORDER[self._step]
        _require(
            self._panel is not Panel.SESSIONS
            or self._sessions_points is None
            or (
                self._favorited
                and (self._sessions_tree_point is None or self._inspected)
            )
        )
        _require(
            self._panel is not Panel.STORAGE
            or (
                (self._refresh_point is None or self._refreshed)
                and (self._measure_point is None or self._measured)
            )
        )
        _require(self._settled(self._panel, deadline) == self._baseline)
        routed = self._clicks.click(role, point, deadline=deadline)
        _require(
            type(routed) is RoutedClick
            and type(routed.target) is Target
            and (routed.target.pid, routed.target.window)
            == (self._terminal._tab._child.pid, self._window)
            and (routed.target.root_x, routed.target.root_y) == point
        )
        self._baseline, self._panel = self._finish_visit(panel, deadline), panel
        self._step += 1
        self._spent = self._step == len(self._actions)
        return panel

    def refresh_sessions(self, original, *, podman_sha256, deadline):
        """Compare the complete small page with independent workspace metadata."""
        _require(not self._spent)
        self._spent = True
        _require(
            self._panel is Panel.SESSIONS
            and self._sessions_points is not None
            and self._sessions is None
            and type(deadline) in (int, float)
            and monotonic() < deadline <= self._terminal._deadline
            and self._settled(Panel.SESSIONS, deadline) == self._baseline
        )
        from .manager_sessions_exercise import SessionsSequence

        sequence = SessionsSequence(self, original, podman_sha256=podman_sha256)
        sequence.refresh(self._sessions_points[0], deadline=deadline)
        self._sessions, self._spent = sequence, False

    def favorite_session(self, *, deadline):
        """Toggle only the original synthetic Chat root's document favorite."""
        _require(not self._spent)
        self._spent = True
        _require(
            self._panel is Panel.SESSIONS
            and self._sessions is not None
            and not self._favorited
            and type(deadline) in (int, float)
            and monotonic() < deadline <= self._terminal._deadline
        )
        observed = self._sessions.favorite(self._sessions_points[1], deadline=deadline)
        self._favorited, self._spent = True, False
        return observed

    def inspect_session_tree(self, *, deadline):
        """Spend the separate approved archived-root Inspect tree step once."""
        _require(not self._spent)
        self._spent = True
        _require(
            self._panel is Panel.SESSIONS
            and self._favorited
            and self._sessions_tree_point is not None
            and not self._inspected
            and type(deadline) in (int, float)
            and monotonic() < deadline <= self._terminal._deadline
        )
        observed = self._sessions.inspect_tree(
            self._sessions_tree_point, deadline=deadline
        )
        self._inspected, self._spent = True, False
        return observed

    def refresh_storage(self, *, deadline):
        """Spend the optional reviewed inventory step on the same open Storage card."""
        _require(not self._spent)
        self._spent = True
        _require(
            self._panel is Panel.STORAGE
            and self._refresh_point is not None
            and not self._refreshed
            and type(deadline) in (int, float)
            and monotonic() < deadline <= self._terminal._deadline
            and self._settled(Panel.STORAGE, deadline) == self._baseline
        )
        self._storage_result = manager_storage_refresh.refresh(
            self._terminal,
            self._clicks,
            self._held,
            self._baseline[2],
            self._refresh_point,
            self._window,
            deadline=deadline,
        )
        self._refreshed, self._spent = True, False

    def measure_storage(self, *, deadline):
        """Spend the separate reviewed Measure usage point after inventory."""
        _require(not self._spent)
        self._spent = True
        _require(
            self._panel is Panel.STORAGE
            and self._refreshed
            and self._measure_point is not None
            and not self._measured
            and type(deadline) in (int, float)
            and monotonic() < deadline <= self._terminal._deadline
            and self._settled(Panel.STORAGE, deadline) == self._baseline
        )
        self._storage_result, measurement = manager_storage_refresh.measure(
            self._terminal,
            self._clicks,
            self._held,
            self._baseline[2],
            self._measure_point,
            self._window,
            inventory=self._storage_result,
            deadline=deadline,
        )
        self._measured, self._spent = True, False
        return measurement


@contextmanager
def bind_manager_panels(
    clicks, held, plan, *, window, deadline, allow_settings_baseline=False
):
    """Use the paired primary stock tab while the Original native root is visible.

    Supply the same `ForegroundClicks`, `HeldSendChild` and XID used for the
    paired turn checks. The whole suffix has the existing Terminal window
    witness's 90-second bound. With a reviewed Storage point, call
    `refresh_storage` after opening Storage and before advancing. A separate
    reviewed measurement point requires `measure_storage` after Refresh.
    With reviewed Sessions points, call `refresh_sessions` then
    `favorite_session` on the same open Sessions panel before advancing.
    A reviewed tree point also requires `inspect_session_tree` after Favorite.
    """
    _require(
        type(clicks) is foreground_clicks.ForegroundClicks
        and type(held) is HeldSendChild
        and clicks._foreground.process is held._process
        and type(plan) is ManagerPanelPlan
        and type(window) is int
        and 3 < window <= 0x1FFFFFFF
        and type(deadline) in (int, float)
        and 0 < deadline - monotonic() <= terminal._MAX_SECONDS
    )
    browser, tab = clicks._browser, clicks._tab
    with terminal.bind_terminal_window(
        browser, tab, native_origin=clicks._origin, root=clicks._root, deadline=deadline
    ) as witness:
        original = ax._original_session_url(
            witness._binding._url, clicks._origin, clicks._root
        )
        visits = _PanelVisits(
            witness,
            clicks,
            held,
            plan,
            window,
            original,
            allow_settings_baseline=allow_settings_baseline,
        )
        try:
            yield visits
            _require(visits._step == len(_ORDER))
        finally:
            visits._spent = True

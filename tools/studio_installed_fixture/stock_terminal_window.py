"""Source-only, read-only AX witness for one Studio terminal window excursion.

The frozen desktop driver supplies the already-owned browser, original tab,
and owner-bound native origin/root. First sample the Original view's exact
route, then the dock, one actual pop-out, and the same manager redocked. This
observer neither causes those transitions nor authorizes any action. AX
showing/visible states do not prove compositor visibility, opener or DOM
identity, gesture delivery, native PTY continuity, or physical closure.

Only the source-reviewed control and layout tokens below are admissible.
Stock Brave/Firefox popup AX layouts have not been qualified; in particular
we cannot infer a unique selected tab from a frame with no exposed tab strip.
An absent popup says nothing about the browser's default blocking policy.
The caller still needs the actual bounded stock run, separate gesture/close
evidence, and independent exact owner, PTY and attachment readbacks.
"""

from contextlib import contextmanager
import os
from threading import current_thread
from time import monotonic
from weakref import WeakSet

from oc_box.web_manager_terminal_view import valid_viewport_size

from . import stock_browser
from . import stock_window as ax


_ACTIVE = WeakSet()
_TITLE = "Studio session terminal"
_OPEN = "Open in new window"
_RETURN = "Return to dock and close window"
_INPUT = "Terminal input"
_VIEWPORT = "Terminal viewport"
_WINDOW_NOTICE = "The same terminal is in a separate window. Return there to dock it."
_BLOCKED_NOTICE = (
    "The browser blocked the new window. The docked terminal is still available."
)
_RETIRED_NOTICE = (
    "The old terminal surface is retired. The same terminal is back in the dock."
)
_MAX_SECONDS = 240
_SHOWN = (ax._SHOWING, ax._VISIBLE)
_ENABLED = (*_SHOWN, ax._ENABLED, ax._SENSITIVE)
_VIEWPORT_ROLES = frozenset({"landmark", "region", "panel", "scroll pane"})
_SCOPE = "stock-terminal-window-scope-unverified"
_PANEL = "stock-terminal-panel-unverified"
_POPUP = "stock-terminal-popup-unverified"


def local_resize_copy(columns, rows):
    return (
        f"Local resize and viewport confirmed at {columns} columns and {rows} rows; "
        "native size was not verified."
    )


def _shown(read, ref):
    return ref is not None and ax._has(read.state(ref), *_SHOWN)


def _selected_document(read, anchors, url):
    return (
        _shown(read, anchors.tab_list)
        and ax._has(read.state(anchors.tab), ax._SELECTED, *_SHOWN)
        and _shown(read, anchors.document)
        and read.document_url(anchors.document) == url
    )


def _frames(read, anchors, pid, labels, count):
    registry = (ax._REGISTRY, ax._ROOT)
    apps = [
        ref
        for ref in read.children(registry)
        if read.peer("GetConnectionUnixProcessID", ref[0]) == pid
    ]
    app = anchors.app
    ax._require(
        read.bus_id() == anchors.bus_id
        and apps == [app]
        and read.peer("GetConnectionUnixUser", app[0]) == os.getuid()
        and read.role(app) == "application"
        and read.name(app) in labels[0],
        _SCOPE,
    )
    frames = ax._app_frames(read, app, expected=count)
    ax._require(
        len(frames) == len(set(frames)) == count
        and anchors.frame in frames
        and all(frame[0] == app[0] and frame != app for frame in frames),
        "stock-terminal-window-count-unverified",
    )
    return frozenset(frames)


def _chrome(read, anchors, frame, url, title, *, popup=False):
    """Bounded chrome-only walk, allowing the other observed frame to be active."""
    app = anchors.app
    ax._require(read.role(frame) == "frame", _SCOPE)
    seen = {app, frame}
    todo = [(node, 1, None) for node in read.children(frame)]
    lists, tabs, hidden_tabs, documents = [], [], [], []
    while todo:
        node, depth, tab_list = todo.pop()
        ax._require(
            node[0] == app[0]
            and node not in seen
            and len(seen) < ax._NODES
            and depth <= ax._DEPTH,
            _SCOPE,
        )
        seen.add(node)
        role = read.role(node)
        if role.startswith("document"):
            # Include hidden documents in the count; never visit page contents.
            ax._require(role == "document web", _SCOPE)
            documents.append(node)
            continue
        if role in ("dialog", "alert", "file chooser"):
            ax._require(not _shown(read, node), _SCOPE)
        if role == "page tab list":
            if read._document_url_attribute == "URI" and not _shown(read, node):
                if popup:
                    tab_list = False
            else:
                lists.append(node)
                tab_list = node
        elif role == "page tab":
            if popup and tab_list is False and not _shown(read, node):
                hidden_tabs.append(node)
                continue
            tabs.append((tab_list, node))
            continue
        todo.extend((ref, depth + 1, tab_list) for ref in read.children(node))
    chromeless = popup and len(lists) == len(tabs) == 0 and len(hidden_tabs) <= 1
    if not chromeless:
        ax._require(
            len(lists) == len(tabs) == 1 and tabs[0][0] == lists[0],
            "stock-terminal-window-tab-unverified",
        )
    ax._require(len(documents) == 1, _SCOPE)
    window = ax._WindowAnchors(
        anchors.bus_id,
        app,
        frame,
        frame if chromeless else lists[0],
        documents[0] if chromeless else tabs[0][1],
        documents[0],
    )
    ax._require(
        (
            _shown(read, window.document) and read.document_url(window.document) == url
            if chromeless
            else _selected_document(read, window, url)
            and ax._tab_matches(read.name(window.tab), title)
        )
        and read.name(window.document) == title,
        _SCOPE,
    )
    return window


def _named(read, node, text, state=_SHOWN):
    return (
        node is not None
        and ax._has(read.state(node), *state)
        and read.name(node) == text
    )


def _manager_panel(read, document, *, phase):
    tree = ax._TurnTree(read, document)  # Structural reads only; never .body().
    structure = ax._STRUCTURE
    mount = ax.MarkupStep("div", structure, ("id", "studio-terminal"))
    card = ax.MarkupStep("section", structure, ("class", "workspace-manager-card"))
    path = tree.path(document, (ax._MAIN, mount, card))
    panel = path[-1]

    def locate(parent, tag, role, css_class=None):
        key = ("class", css_class) if css_class is not None else None
        return tree.locate(parent, ax.MarkupStep(tag, role, key))

    dock = locate(panel, "div", structure, "workspace-manager-terminal-dock")
    input_slot = locate(panel, "div", structure, "workspace-manager-terminal-input")
    toolbar = locate(panel, "div", structure, "workspace-manager-toolbar")
    ax._require(toolbar is None or _shown(read, toolbar), _PANEL)
    open_button = locate(
        panel if toolbar is None else toolbar,
        "button",
        {"push button"},
        "workspace-manager-terminal-popout",
    )
    notice = locate(
        panel, "p", {"status bar"}, "workspace-manager-terminal-window-status"
    )
    notice_shown = _shown(read, notice)
    line = tree.children(notice) if notice_shown else ()
    gecko_notice = (
        notice_shown
        and not line
        and getattr(read, "_document_url_attribute", None) == "DocURL"
    )
    copy = {
        "popup": _WINDOW_NOTICE,
        "passive": _RETIRED_NOTICE,
        "blocked": _BLOCKED_NOTICE,
    }.get(phase)
    if copy is None:
        if gecko_notice:
            ax._require(not tree.has_body(notice), _PANEL)
        else:
            ax._require(not line, _PANEL)
    else:
        if gecko_notice:
            ax._require(tree.body((notice,), copy)[1] is not None, _PANEL)
        else:
            ax._require(
                len(line) == 1
                and line[0][1] in ("static", "text")
                and _named(read, line[0][0], copy),
                _PANEL,
            )
    if phase == "popup":
        direct_input = locate(panel, "textarea", {"entry", "text"})
        direct_viewport = locate(
            panel, "div", _VIEWPORT_ROLES, "workspace-manager-terminal-viewport"
        )
        ax._require(
            not any(
                _shown(read, ref)
                for ref in (
                    dock,
                    input_slot,
                    open_button,
                    direct_input,
                    direct_viewport,
                )
            ),
            _PANEL,
        )
        return path, ()
    ax._require(
        (dock is None or _shown(read, dock))
        and (input_slot is None or _shown(read, input_slot))
        and _named(read, open_button, _OPEN),
        _PANEL,
    )
    open_state = read.state(open_button)
    if phase == "passive":
        ax._require(
            not any(ax._has(open_state, bit) for bit in (ax._ENABLED, ax._SENSITIVE)),
            _PANEL,
        )
    else:
        ax._require(ax._has(open_state, ax._ENABLED, ax._SENSITIVE), _PANEL)
    input_ = locate(
        panel if input_slot is None else input_slot, "textarea", {"entry", "text"}
    )
    # The anonymous screen slot and the adopted mount are direct unclassed DOM
    # divs that Chromium may flatten. Require the exact known chain without
    # consuming the classed viewport itself; don't walk unrelated subtrees.
    dock_parent = panel if dock is None else dock
    viewport_step = ax.MarkupStep(
        "div",
        _VIEWPORT_ROLES,
        ("class", "workspace-manager-terminal-viewport"),
    )
    viewport = None
    current = dock_parent
    try:
        for _ in range(3):
            found = tree.locate(current, viewport_step)
            if found is not None:
                ax._require(_shown(read, found), _PANEL)
                viewport = found
                break
            wrappers = [
                node
                for node, role in tree.children(current)
                if role in structure and read.markup(node) == {"tag": "div"}
            ]
            ax._require(len(wrappers) == 1 and _shown(read, wrappers[0]), _PANEL)
            current = wrappers[0]
        ax._require(viewport is not None, _PANEL)
    except ax.WindowUnverified:
        raise ax.WindowUnverified(_PANEL) from None
    ax._require(
        _named(read, input_, _INPUT, (*_ENABLED, ax._EDITABLE))
        and _named(read, viewport, _VIEWPORT),
        _PANEL,
    )
    return path, (open_button, input_, viewport)


def _resize_status(read, document, card, size):
    tree = ax._TurnTree(read, document)
    expected = local_resize_copy(*size)
    matches = []
    for node, role in tree.children(card):
        if (
            role == "status bar"
            and read.markup(node) == {"tag": "p"}
            and _shown(read, node)
        ):
            if tree.has_body(node):
                path, digest = tree.body((node,), expected)
                if digest is not None:
                    matches.append(path)
    ax._require(len(matches) == 1, _PANEL)
    return matches[0]


def _popup_controls(read, document):
    # Source: makeChild() creates the toolbar (Return, input), slot (the
    # adopted viewport), and hidden span ruler. Chrome may flatten divs.
    tree = ax._TurnTree(read, document)
    todo = [(document, 0)]
    found = {}
    while todo:
        parent, depth = todo.pop()
        ax._require(depth <= 4, _POPUP)
        branches = tree.children(parent)
        ax._require(len(tree.seen) <= 16, _POPUP)
        for node, role in branches:
            markup = read.markup(node)
            if role in ax._STRUCTURE | {"scroll pane"} and markup in (
                {"tag": "div"},
                {"tag": "body"},
            ):
                todo.append((node, depth + 1))
                continue
            if markup == {"tag": "span"} and not _shown(read, node):
                continue  # Hidden layout ruler; never read its name.
            if role == "push button" and markup == {"tag": "button"}:
                label, state = _RETURN, _ENABLED
            elif role in ("entry", "text") and markup == {"tag": "textarea"}:
                label, state = _INPUT, (*_ENABLED, ax._EDITABLE)
            elif role in _VIEWPORT_ROLES and markup == {
                "tag": "div",
                "class": "workspace-manager-terminal-viewport",
            }:
                label, state = _VIEWPORT, _SHOWN
            else:
                raise ax.WindowUnverified(_POPUP)
            # Stop at the control/surface. In particular, never enumerate
            # cells, read an editor value, or query accessible Text.
            ax._require(label not in found and _named(read, node, label, state), _POPUP)
            found[label] = node
    ax._require(found.keys() == {_RETURN, _INPUT, _VIEWPORT}, _POPUP)
    return tuple(found[label] for label in (_RETURN, _INPUT, _VIEWPORT))


class _TerminalWindow:
    def __init__(self, browser, tab, original, deadline):
        self._browser, self._tab, self._binding = browser, tab, tab._manager
        self._anchors = self._binding._anchors
        self._original, self._root_path = original, None
        self._thread, self._deadline = current_thread(), deadline
        self._phase = "original"
        self._panel = self._popup = None
        self._dock_controls = None

    def _current(self):
        browser, tab, binding = self._browser, self._tab, self._binding
        ax._require(
            current_thread() is self._thread
            and monotonic() < self._deadline
            and browser._binding is tab
            and browser._navigation_started
            and tab._armed
            and tab._spent
            and tab._manager is binding
            and type(tab._child) is ax._Owned
            and tab._child is binding._child
            and binding._anchors is self._anchors
            and tab._child.binary == browser._pins[-1][0]
            and tab._child.pid == browser.check_current(),
            _SCOPE,
        )

    def _pair(self, phase, *, size=None):
        binding, anchors = self._binding, self._anchors
        popped = phase == "popup"
        count = 2 if popped else 1
        pid = self._tab._child.pid
        with binding._pinned_read(deadline=self._deadline) as read:
            frames = _frames(read, anchors, pid, binding._labels, count)
            ax._require(
                read.name(anchors.frame) in binding._labels[1]
                and _chrome(read, anchors, anchors.frame, binding._url, ax._STUDIO)
                == anchors,
                _SCOPE,
            )
            self._check_root(read)
            extra = None
            if popped:
                (frame,) = frames - {anchors.frame}
                child = _chrome(read, anchors, frame, ax._BLANK_URL, _TITLE, popup=True)
                ax._require(
                    not {child.tab_list, child.tab, child.document, frame}
                    & {anchors.tab_list, anchors.tab, anchors.document, anchors.frame},
                    _POPUP,
                )
                extra = child, _popup_controls(read, child.document)
            panel = _manager_panel(read, anchors.document, phase=phase)
            sized = (
                None
                if size is None
                else _resize_status(read, anchors.document, panel[0][-1], size)
            )
            states = [read.state(frame) for frame in frames]
            ax._require(
                all(
                    ax._has(state, *_SHOWN) and not ax._has(state, ax._ICONIFIED)
                    for state in states
                )
                and (
                    sum(ax._has(state, ax._ACTIVE) for state in states) == 1
                    or (
                        read._document_url_attribute == "URI"
                        and not any(ax._has(state, ax._ACTIVE) for state in states)
                        and all(
                            ax._has(state, ax._ENABLED, ax._SENSITIVE)
                            for state in states
                        )
                    )
                )
                and _selected_document(read, anchors, binding._url)
                and (
                    extra is None
                    or (
                        _shown(read, extra[0].document)
                        and read.document_url(extra[0].document) == ax._BLANK_URL
                        if extra[0].tab == extra[0].document
                        else _selected_document(read, extra[0], ax._BLANK_URL)
                    )
                )
                and _frames(read, anchors, pid, binding._labels, count) == frames,
                _SCOPE,
            )
            self._check_root(read)
            return (panel, extra) if size is None else (panel, extra, sized)

    def _check_root(self, read):
        document = self._anchors.document
        path = ax._studio_view_path(
            ax._TurnTree(read, document), document, self._original
        )
        ax._require(self._root_path is None or path == self._root_path, _SCOPE)
        return path

    def _settled(self, phase, probe):
        try:
            ax._require(self._phase in phase, _SCOPE)
            self._current()
            before = probe()
            self._current()
            after = probe()
            self._current()
            ax._require(before == after, "stock-terminal-window-sample-changed")
            return before
        except (AttributeError, OSError, ValueError, stock_browser.BrowserUnverified):
            raise ax.WindowUnverified(_SCOPE) from None

    def _sample(self, required, next_phase, observed):
        try:
            (panel, controls), extra = self._settled(
                required, lambda: self._pair(observed)
            )
            ax._require(self._panel is None or self._panel == panel, _PANEL)
            ax._require(
                observed != "popup" or self._popup is None or self._popup == extra,
                _POPUP,
            )
            if observed == "blocked":
                ax._require(self._dock_controls == controls, _PANEL)
            elif observed == "dock" and next_phase == "dock":
                self._dock_controls = controls
            self._panel, self._popup, self._phase = panel, extra, next_phase
        except BaseException:
            self._phase = "closed"
            raise

    def observe_dock(self):
        """Check the ready dock before the separate trusted pop-out gesture."""
        self._sample(("original",), "dock", "dock")

    def observe_popout(self):
        """Check both frames and only the exact previously seen popup on recheck."""
        self._sample(("dock", "popup"), "popup", "popup")

    def observe_popup_fit(self, columns, rows):
        """Read the exact held popup and its paired manager's local size notice."""
        try:
            ax._require(valid_viewport_size(columns, rows), _PANEL)
            (panel, _), popup, _ = self._settled(
                ("popup",), lambda: self._pair("popup", size=(columns, rows))
            )
            ax._require(
                panel == self._panel and popup is not None and popup == self._popup,
                _POPUP,
            )
        except BaseException:
            self._phase = "closed"
            raise

    def observe_blocked(self):
        """Read the explicit blocked notice with the original usable dock.

        Call only after a separately traced Open gesture. This does not infer
        why `window.open` returned no window or establish controller continuity.
        The observation consumes this excursion instead of retrying Open.
        """
        self._sample(("dock",), "closed", "blocked")

    def observe_redock(self, *, passive=False):
        """Check redock after separate evidence of Return or browser close.

        A passive return leaves a retirement notice and a disabled Open control.
        That state alone is also compatible with navigation/replacement.
        """
        ax._require(type(passive) is bool, _SCOPE)
        self._sample(("popup",), "closed", "passive" if passive else "dock")


@contextmanager
def bind_terminal_window(browser, tab, *, native_origin, root, deadline):
    """Use only the original already-enrolled tab and an independently bound root.

    Call with Original OpenCode showing the expected root before opening the
    terminal panel. Only bounded structural AX evidence stays in memory. An
    unobserved, blocked, or unfamiliar popup cannot yield a redock observation.
    """
    now = monotonic()
    ax._require(
        type(browser) is stock_browser.StockBrowser
        and type(tab) is ax._ExistingTab
        and browser._binding is tab
        and browser._navigation_started
        and tab._armed
        and tab._spent
        and type(tab._manager) is ax._WindowBinding
        and type(deadline) in (float, int)
        and now < deadline < float("inf")
        and browser not in _ACTIVE,
        _SCOPE,
    )
    original = ax._original_session_url(tab._manager._url, native_origin, root)
    ax._require(original is not None, _SCOPE)
    witness = _TerminalWindow(browser, tab, original, min(deadline, now + _MAX_SECONDS))

    def root_path():
        binding = witness._binding
        with binding._observation(deadline=witness._deadline) as read:
            return witness._check_root(read)

    _ACTIVE.add(browser)
    try:
        witness._root_path = witness._settled(("original",), root_path)
        yield witness
    finally:
        witness._phase = "closed"
        _ACTIVE.remove(browser)

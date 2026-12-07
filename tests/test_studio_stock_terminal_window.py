"""Synthetic AX trees only. These tests do not qualify a stock popup layout."""

from contextlib import contextmanager
from pathlib import Path
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_studio_stock_window import (
    _APP,
    _BROWSERS,
    _BUS,
    _FRAME,
    _HOST,
    _MAIN,
    _MANAGER,
    _MANAGER_URL,
    _NATIVE_ORIGIN,
    _ORIGINAL,
    _ORIGINAL_URL,
    _PID,
    _browser,
    _ref,
)
from tools.studio_installed_fixture import stock_browser
from tools.studio_installed_fixture import stock_terminal_window as terminal
from tools.studio_installed_fixture import stock_window as ax


_ELF = Path("/opt/synthetic/browser")
_MOUNT, _CARD, _TOOLBAR, _OPEN, _NOTICE, _LINE, _DOCK, _SLOT, _SURFACE, _INPUT_SLOT = (
    _ref(segment)
    for segment in (
        "mount",
        "card",
        "toolbar",
        "open",
        "notice",
        "notice_text",
        "dock",
        "screen_slot",
        "screen_mount",
        "input_slot",
    )
)
_INPUT, _VIEW, _POP, _TABS, _TAB, _DOCUMENT, _RETURN, _POP_INPUT, _POP_VIEW = (
    _ref(segment)
    for segment in (
        "input",
        "view",
        "pop",
        "popup_tabs",
        "popup_tab",
        "popup_doc",
        "return",
        "popup_input",
        "popup_view",
    )
)
_PRIVACY_BOUNDARY = (_INPUT, _POP_INPUT, _VIEW, _POP_VIEW, _ORIGINAL)
_READY = (1 << ax._ENABLED) | (1 << ax._SENSITIVE)


def _show_dock(tree, *, passive=False):
    tree.children[_APP] = [_FRAME]
    tree.children[_MAIN] = [_HOST, _MOUNT]
    tree.children[_CARD] = [_TOOLBAR, _DOCK, _INPUT_SLOT]
    tree.children[_TOOLBAR] = [_OPEN]
    tree.states[_FRAME] = tree.shown
    if passive:
        tree.children[_CARD].append(_NOTICE)
        tree.names[_LINE] = (
            "The old terminal surface is retired. The same terminal is back in the dock."
        )
        tree.states[_OPEN] = tree.shown


def _show_popup(tree):
    tree.children[_APP] = [_FRAME, _POP]
    tree.children[_CARD] = [_TOOLBAR, _NOTICE]
    tree.children[_TOOLBAR] = []
    tree.states[_FRAME] = tree.shown & ~(1 << ax._ACTIVE)


@contextmanager
def _layout(kind=_BROWSERS[0], *, root="sesSeed"):
    browser_name, key, _, app, frame = kind
    replies = {
        (_MANAGER, key): _MANAGER_URL,
        (_ORIGINAL, key): _ORIGINAL_URL,
        (_DOCUMENT, key): "about:blank",
    }
    with _browser(app, frame, replies) as tree:
        tree.children.update(
            {
                _MOUNT: [_CARD],
                _CARD: [_TOOLBAR, _DOCK, _INPUT_SLOT],
                _TOOLBAR: [_OPEN],
                _NOTICE: [_LINE],
                _DOCK: [_SLOT],
                _SLOT: [_SURFACE],
                _SURFACE: [_VIEW],
                _INPUT_SLOT: [_INPUT],
                _POP: [_TABS, _DOCUMENT],
                _TABS: [_TAB],
                _DOCUMENT: [_RETURN, _POP_INPUT, _POP_VIEW],
            }
        )
        for ref, role, tag, attributes in (
            (_MOUNT, "section", "div", {"id": "studio-terminal"}),
            (_CARD, "section", "section", {"class": "workspace-manager-card"}),
            (_TOOLBAR, "section", "div", {"class": "workspace-manager-toolbar"}),
            (
                _OPEN,
                "push button",
                "button",
                {"class": "workspace-manager-terminal-popout"},
            ),
            (
                _NOTICE,
                "status bar",
                "p",
                {"class": "workspace-manager-terminal-window-status"},
            ),
            (_LINE, "static", "span", {}),
            (_DOCK, "section", "div", {"class": "workspace-manager-terminal-dock"}),
            (_SLOT, "section", "div", {}),
            (_SURFACE, "section", "div", {}),
            (
                _INPUT_SLOT,
                "section",
                "div",
                {"class": "workspace-manager-terminal-input"},
            ),
            (_INPUT, "entry", "textarea", {}),
            (
                _VIEW,
                "landmark",
                "div",
                {"class": "workspace-manager-terminal-viewport"},
            ),
            (_POP, "frame", None, {}),
            (_TABS, "page tab list", None, {}),
            (_TAB, "page tab", None, {}),
            (_DOCUMENT, "document web", None, {}),
            (_RETURN, "push button", "button", {}),
            (_POP_INPUT, "entry", "textarea", {}),
            (
                _POP_VIEW,
                "landmark",
                "div",
                {"class": "workspace-manager-terminal-viewport"},
            ),
        ):
            tree.roles[ref] = role
            if tag is not None:
                tree.markup[ref] = {"tag": tag, **attributes}
        tree.names.update(
            {
                _TAB: "Studio session terminal",
                _DOCUMENT: "Studio session terminal",
                _RETURN: "Return to dock and close window",
                _INPUT: "Terminal input",
                _POP_INPUT: "Terminal input",
                _VIEW: "Terminal viewport",
                _POP_VIEW: "Terminal viewport",
                _OPEN: "Open in new window",
                _LINE: "The same terminal is in a separate window. Return there to dock it.",
            }
        )
        for ref in (_OPEN, _RETURN):
            tree.states[ref] = tree.shown | _READY
        for ref in (_INPUT, _POP_INPUT):
            tree.states[ref] = tree.shown | _READY | (1 << ax._EDITABLE)
        # _WindowBinding performs its ordinary strict initial AX proof.
        process = SimpleNamespace(pid=_PID)
        owned = ax._Owned(process, _ELF, None, None)
        browser = object.__new__(stock_browser.StockBrowser)
        browser._navigation_started = True
        browser._pins = ((_ELF, None, None),)
        tab = object.__new__(ax._ExistingTab)
        tab._child = owned
        tab._url = _MANAGER_URL
        tab._armed = tab._spent = True
        browser._binding = tab
        deadline = monotonic() + 10
        with (
            patch.object(ax._Owned, "check"),
            patch.object(
                stock_browser.StockBrowser, "check_current", return_value=_PID
            ),
        ):
            tab._manager = ax._WindowBinding(
                owned, browser_name, _MANAGER_URL, _BUS, deadline=deadline
            )
            bind = terminal.bind_terminal_window(
                browser, tab, native_origin=_NATIVE_ORIGIN, root=root, deadline=deadline
            )
            yield tree, browser, tab, replies, bind


class TerminalWindowTests(unittest.TestCase):
    def test_same_manager_and_one_popup_then_dock_with_no_text_capture(self):
        for kind in _BROWSERS:
            with (
                self.subTest(browser=kind[0]),
                _layout(kind) as (tree, _, tab, _, bind),
            ):
                with bind as witness:
                    _show_dock(tree)
                    witness.observe_dock()
                    _show_popup(tree)
                    witness.observe_popout()
                    witness.observe_popout()
                    # The ordinary window probe used for Send refuses the
                    # same two-frame observation.
                    with (
                        self.assertRaisesRegex(
                            ax.WindowUnverified, "stock-frame-unverified"
                        ),
                        tab._manager._pinned_read() as read,
                    ):
                        ax._window(read, tab._child, tab._manager._labels, _MANAGER_URL)
                    _show_dock(tree)
                    witness.observe_redock()
                with self.assertRaises(ax.WindowUnverified):
                    witness.observe_dock()
                reads = ax._Read.children.call_args_list
                self.assertFalse(
                    any(call.args[0] in _PRIVACY_BOUNDARY for call in reads)
                )
                requests = [query.args for query in tree.query.call_args_list]
                self.assertTrue(requests)
                self.assertTrue(
                    all(
                        args[2:4] == ("org.a11y.atspi.Document", "GetAttributeValue")
                        and args[-1] == kind[1]
                        for args in requests
                    )
                )

    def test_root_requires_the_original_exact_native_route(self):
        with _layout(root="sesOther") as (_, _, _, _, bind):
            with self.assertRaisesRegex(ax.WindowUnverified, "stock-original-document"):
                with bind:
                    self.fail("An unrelated native root was admitted")

    def test_no_popup_does_not_count_as_redock_or_earn_a_retry(self):
        for check in ("observe_popout", "observe_redock"):
            with self.subTest(check=check), _layout() as (tree, _, _, _, bind):
                with bind as witness:
                    _show_dock(tree)
                    witness.observe_dock()
                    with self.assertRaises(ax.WindowUnverified):
                        getattr(witness, check)()
                    _show_popup(tree)
                    with self.assertRaises(ax.WindowUnverified):
                        witness.observe_popout()

    def test_same_browser_is_rechecked_against_the_live_tab(self):
        with _layout() as (tree, browser, _, _, bind), bind as witness:
            _show_dock(tree)
            witness.observe_dock()
            _show_popup(tree)
            browser.check_current.return_value = _PID + 1
            with self.assertRaisesRegex(
                ax.WindowUnverified, "stock-terminal-window-scope"
            ):
                witness.observe_popout()

    def test_manager_tab_replacement_with_the_same_url_refuses(self):
        with _layout() as (tree, _, tab, replies, bind), bind as witness:
            _show_dock(tree)
            witness.observe_dock()
            _show_popup(tree)
            replacement = _ref("other_manager")
            anchors = tab._manager._anchors
            tree.children[_FRAME] = [anchors.tab_list, replacement]
            tree.roles[replacement] = tree.roles[_MANAGER]
            tree.names[replacement] = tree.names[_MANAGER]
            replies[replacement, "URI"] = _MANAGER_URL
            with self.assertRaisesRegex(
                ax.WindowUnverified, "stock-terminal-window-scope"
            ):
                witness.observe_popout()

    def test_popup_url_rechecked_after_reading_the_controls(self):
        with _layout() as (tree, _, _, replies, bind), bind as witness:
            _show_dock(tree)
            witness.observe_dock()
            _show_popup(tree)
            original = ax._Read.name.side_effect

            def name(ref):
                if ref == _LINE:
                    replies[_DOCUMENT, "URI"] = _MANAGER_URL
                return original(ref)

            ax._Read.name.side_effect = name
            with self.assertRaisesRegex(
                ax.WindowUnverified, "stock-terminal-window-scope"
            ):
                witness.observe_popout()

    def test_unqualified_popup_and_original_are_refused(self):
        cases = {
            "third frame": lambda t, _: t.children[_APP].append(_ref("third")),
            "no exposed popup tab strip": lambda t, _: t.children[_POP].remove(_TABS),
            "extra popup tab": lambda t, _: t.children[_TABS].append(_ref("tab")),
            "hidden manager": lambda t, _: t.states.update({_FRAME: 0}),
            "unrelated document": lambda _, r: r.update(
                {(_DOCUMENT, "URI"): _MANAGER_URL}
            ),
            "lookalike title without controls": lambda t, _: t.children[
                _DOCUMENT
            ].clear(),
            "extra input": lambda t, _: t.children[_DOCUMENT].append(_INPUT),
            "manager dock still visible": lambda t, _: t.children[_CARD].append(_DOCK),
            "wrong manager state": lambda t, _: t.names.update(
                {_LINE: "Browser refused this."}
            ),
        }
        for name, alter in cases.items():
            with self.subTest(name=name), _layout() as (tree, _, _, replies, bind):
                with bind as witness:
                    _show_dock(tree)
                    witness.observe_dock()
                    _show_popup(tree)
                    alter(tree, replies)
                    with self.assertRaises(ax.WindowUnverified):
                        witness.observe_popout()

    def test_replacement_does_not_requalify_as_same_popup(self):
        with _layout() as (tree, _, _, replies, bind), bind as witness:
            _show_dock(tree)
            witness.observe_dock()
            _show_popup(tree)
            witness.observe_popout()
            replacement = _ref("other_popup_doc")
            tree.children[_POP] = [_TABS, replacement]
            tree.children[replacement] = tree.children[_DOCUMENT]
            tree.roles[replacement] = "document web"
            tree.names[replacement] = tree.names[_DOCUMENT]
            replies[replacement, "URI"] = "about:blank"
            with self.assertRaisesRegex(ax.WindowUnverified, "stock-terminal-popup"):
                witness.observe_popout()

    def test_passive_redock_requires_retirement_notice_and_disabled_open(self):
        for expected_passive, observed_passive in (
            (True, True),
            (True, False),
            (False, True),
        ):
            with self.subTest(expected=expected_passive, observed=observed_passive):
                with _layout() as (tree, _, _, _, bind), bind as witness:
                    _show_dock(tree)
                    witness.observe_dock()
                    _show_popup(tree)
                    witness.observe_popout()
                    _show_dock(tree, passive=observed_passive)
                    if expected_passive == observed_passive:
                        witness.observe_redock(passive=expected_passive)
                    else:
                        with self.assertRaisesRegex(
                            ax.WindowUnverified, "stock-terminal-panel"
                        ):
                            witness.observe_redock(passive=expected_passive)

    def test_replacement_still_open_is_not_redock_even_if_dock_is_visible(self):
        with _layout() as (tree, _, _, replies, bind), bind as witness:
            _show_dock(tree)
            witness.observe_dock()
            _show_popup(tree)
            witness.observe_popout()
            _show_dock(tree, passive=True)
            tree.children[_APP].append(_POP)
            replies[_DOCUMENT, "URI"] = _MANAGER_URL
            with self.assertRaisesRegex(
                ax.WindowUnverified, "stock-terminal-window-count"
            ):
                witness.observe_redock(passive=True)

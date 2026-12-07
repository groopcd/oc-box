"""Offline boundaries for the installed manager panel and sizing readbacks."""

from contextlib import contextmanager
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_studio_stock_terminal_window import _CARD, _READY, _layout, _show_dock
from test_studio_stock_window import (
    _BROWSERS,
    _HOST,
    _IFRAME,
    _MAIN,
    _NATIVE_ORIGIN,
    _ORIGINAL,
    _ORIGINAL_URL,
    _PID,
    _ref,
)
from tools.studio_installed_fixture import (
    foreground_clicks,
    manager_panel_exercise as manager,
    stock_window as ax,
    x11_delivery,
)
from tools.studio_installed_fixture.send_coordination import (
    HeldSendChild,
    SendCoordinationRefused,
)


_WINDOW = 11
_POINTS = ((30, 20), (60, 20), (90, 20), (120, 20))
_STEPS = (
    ("open-sessions", "Sessions"),
    ("open-logs", "Logs"),
    ("open-storage", "Storage"),
    ("open-terminals", "Terminals"),
)
_READ_PIN = _ref("reads_mount")
_RESULT = _ref("result_data")
_TERMINAL_PIN = _ref("terminal_mount")
_READ_CONTROLS = {
    "Status": ("Refresh status",),
    "Sessions": ("Refresh sessions",),
    "Logs": ("Refresh logs", "Follow logs"),
    "Storage": ("Refresh storage", "Measure usage"),
}
_CONFIRMED = (
    "Local resize and viewport confirmed at 82 columns and 25 rows; "
    "native size was not verified."
)


def _node(tree, name, tag, role, *, parent, label="", css_class=None, ref=None):
    ref = _ref(name) if ref is None else ref
    tree.children[parent].append(ref)
    tree.children[ref] = []
    tree.markup[ref] = {"tag": tag}
    if css_class is not None:
        tree.markup[ref]["class"] = css_class
    tree.roles[ref], tree.names[ref] = role, label
    return ref


def _line(tree, name, text, *, card, status=True):
    paragraph = _node(
        tree, name, "p", "status bar" if status else "paragraph", parent=card
    )
    _node(tree, name + "_text", "span", "static", parent=paragraph, label=text)
    return paragraph


def _panel(tree, name, *, read_mount=_READ_PIN, notices=True):
    tree.children[_MAIN] = [_HOST]
    terminal = name == "Terminals"
    prefix = name.lower()
    mount = _node(
        tree,
        prefix + "_mount",
        "div",
        "section",
        parent=_MAIN,
        ref=_TERMINAL_PIN if terminal else read_mount,
    )
    tree.markup[mount]["id"] = "studio-terminal" if terminal else "studio-status"
    root = (
        mount
        if terminal
        else _node(tree, prefix + "_section", "section", "section", parent=mount)
    )
    card = _node(
        tree,
        prefix + "_card",
        "section" if terminal else "div",
        "section",
        parent=root,
        css_class="workspace-manager-card",
    )
    _node(
        tree,
        prefix + "_heading",
        "h3" if terminal else "h2",
        "heading",
        parent=card if terminal else root,
        label="Existing session terminal" if terminal else name,
    )
    toolbar = _node(
        tree,
        prefix + "_toolbar",
        "div",
        "section",
        parent=card,
        css_class="workspace-manager-toolbar",
    )
    for i, label in enumerate(
        ("Request terminal attachment",) if terminal else _READ_CONTROLS[name]
    ):
        button = _node(
            tree,
            f"{prefix}_control_{i}",
            "button",
            "push button",
            label=label,
            parent=toolbar,
            css_class="workspace-action",
        )
        tree.states[button] = tree.shown | _READY
    if terminal:
        _node(
            tree,
            "popout_button",
            "button",
            "push button",
            label="Open in new window",
            parent=toolbar,
            css_class="workspace-manager-terminal-popout",
        )
    if notices:
        _line(
            tree,
            prefix + "_notice",
            "No terminal attachment requested."
            if terminal
            else "No snapshot requested.",
            card=card,
        )
    if name == "Logs":
        _line(tree, "follow", "Follow is off.", card=card)
    if name == "Storage":
        _line(
            tree,
            "storage_note",
            "Refresh reads inventory without a size scan. Measure usage separately to check available sizes.",
            card=card,
            status=False,
        )
    if not terminal:
        _node(tree, "result", "div", "section", parent=card, ref=_RESULT)


@contextmanager
def _case(kind=_BROWSERS[0]):
    with _layout(kind) as (tree, browser, tab, replies, _):
        browser._binding = tab
        held = object.__new__(HeldSendChild)
        held._process = object()
        router = object.__new__(foreground_clicks.ForegroundClicks)
        router._browser, router._tab = browser, tab
        router._root, router._origin = "sesSeed", _NATIVE_ORIGIN
        router._foreground = SimpleNamespace(process=held._process)
        plan = manager.ManagerPanelPlan(_POINTS)
        _panel(tree, "Status")
        with patch.object(HeldSendChild, "_live") as live:
            yield tree, tab, replies, router, held, plan, live


def _receipt(point, *, window=_WINDOW):
    return manager.RoutedClick(
        x11_delivery.Target(_PID, 10, window, 2, *point), point, 3, 4, 5, 6
    )


class ManagerPanelExerciseTests(unittest.TestCase):
    def test_closed_panel_visits_keep_original_root_and_never_read_result_rows(self):
        for kind in _BROWSERS:
            with (
                self.subTest(browser=kind[0]),
                _case(kind) as (tree, _, _, router, held, plan, live),
            ):
                deadline = monotonic() + 4
                labels = dict(_STEPS)
                self.assertEqual(
                    plan.actions(), tuple(zip(labels, _POINTS, strict=True))
                )

                def route(role, point, *, deadline):
                    _panel(tree, labels[role])
                    return _receipt(point)

                with (
                    patch.object(
                        foreground_clicks.ForegroundClicks, "click", side_effect=route
                    ) as click,
                    manager.bind_manager_panels(
                        router, held, plan, window=_WINDOW, deadline=deadline
                    ) as visits,
                ):
                    panels = [
                        visits.open_next(role, deadline=deadline)
                        for role, _ in plan.actions()
                    ]
                    self.assertEqual(
                        [panel.value[1] for panel in panels], list(labels.values())
                    )
                self.assertEqual(
                    [call.args for call in click.call_args_list], list(plan.actions())
                )
                self.assertGreater(live.call_count, 4)
                reads = ax._Read.children.call_args_list
                self.assertFalse(
                    any(call.args[0] in (_RESULT, _ORIGINAL) for call in reads)
                )

    def test_no_dispatch_without_correct_role_and_held_owner(self):
        for problem in ("wrong-role", "owner-lost", "rebound"):
            with (
                self.subTest(problem=problem),
                _case() as (_, _, _, router, held, plan, live),
            ):
                deadline = monotonic() + 4
                with (
                    patch.object(foreground_clicks.ForegroundClicks, "click") as click,
                    self.assertRaises((ax.WindowUnverified, SendCoordinationRefused)),
                    manager.bind_manager_panels(
                        router, held, plan, window=_WINDOW, deadline=deadline
                    ) as visits,
                ):
                    if problem == "owner-lost":
                        live.side_effect = SendCoordinationRefused(
                            "send-child-not-live"
                        )
                    if problem == "rebound":
                        router._browser._binding = object()
                    role = (
                        "open-storage" if problem == "wrong-role" else "open-sessions"
                    )
                    visits.open_next(role, deadline=deadline)
                click.assert_not_called()

    def test_incomplete_or_uncertain_click_is_not_retried(self):
        for problem in (
            "wrong-window",
            "no-panel",
            "new-mount",
            "new-original",
            "no-notice",
        ):
            with (
                self.subTest(problem=problem),
                _case() as (tree, _, replies, router, held, plan, _),
            ):
                deadline = monotonic() + 4

                def route(role, point, *, deadline):
                    if problem != "no-panel":
                        _panel(
                            tree,
                            "Sessions",
                            notices=problem != "no-notice",
                            read_mount=_ref("replacement")
                            if problem == "new-mount"
                            else _READ_PIN,
                        )
                    if problem == "new-original":
                        other = _node(
                            tree,
                            "replacement_iframe",
                            "div",
                            "document web",
                            parent=_IFRAME,
                        )
                        tree.children[_IFRAME] = [other]
                        replies[other, "URI"] = _ORIGINAL_URL
                    return _receipt(
                        point, window=12 if problem == "wrong-window" else _WINDOW
                    )

                with (
                    patch.object(
                        foreground_clicks.ForegroundClicks, "click", side_effect=route
                    ) as click,
                    patch.object(manager, "_PANEL_SETTLE_SECONDS", 0.05),
                ):
                    with self.assertRaises(ax.WindowUnverified):
                        with manager.bind_manager_panels(
                            router, held, plan, window=_WINDOW, deadline=deadline
                        ) as visits:
                            with self.assertRaises(ax.WindowUnverified):
                                visits.open_next("open-sessions", deadline=deadline)
                            visits.open_next("open-sessions", deadline=deadline)
                    click.assert_called_once()

    def test_waits_on_the_unchanged_prior_panel_without_redispatch(self):
        with _case() as (tree, _, _, router, held, plan, _):
            deadline = monotonic() + 4
            with (
                patch.object(
                    foreground_clicks.ForegroundClicks,
                    "click",
                    return_value=_receipt(_POINTS[0]),
                ) as click,
                patch.object(
                    manager, "sleep", side_effect=lambda _: _panel(tree, "Sessions")
                ) as pause,
                self.assertRaises(
                    ax.WindowUnverified
                ),  # Only the first visit is exercised.
                manager.bind_manager_panels(
                    router, held, plan, window=_WINDOW, deadline=deadline
                ) as visits,
            ):
                self.assertIs(
                    visits.open_next("open-sessions", deadline=deadline),
                    manager.Panel.SESSIONS,
                )
                pause.assert_called_once()
                click.assert_called_once()

    def test_context_requires_all_scheduled_visits(self):
        with _case() as (_, _, _, router, held, plan, _):
            with self.assertRaisesRegex(
                ax.WindowUnverified, "installed-stock-manager-panel-unverified"
            ):
                with manager.bind_manager_panels(
                    router, held, plan, window=_WINDOW, deadline=monotonic() + 4
                ):
                    pass

    def test_docked_resize_requires_a_new_matching_local_viewport_notice(self):
        for problem in (None, "already-set", "wrong-size", "no-update", "root-changed"):
            with (
                self.subTest(problem=problem),
                _layout() as (tree, browser, tab, replies, bind),
            ):
                browser._binding = tab
                with bind as witness:
                    _show_dock(tree)
                    tree.children[_MAIN].insert(0, _HOST)
                    _line(tree, "client", manager._LOCAL_CLIENT, card=_CARD)
                    if problem == "already-set":
                        _line(tree, "update", _CONFIRMED, card=_CARD)
                    witness.observe_dock()

                    def observe():
                        with manager.bind_docked_resize(
                            witness,
                            native_origin=_NATIVE_ORIGIN,
                            root="sesSeed",
                            columns=82,
                            rows=25,
                        ):
                            text = (
                                _CONFIRMED.replace("82", "83")
                                if problem == "wrong-size"
                                else _CONFIRMED
                            )
                            if problem != "no-update":
                                _line(tree, "update", text, card=_CARD)
                            if problem == "root-changed":
                                replies[_ORIGINAL, "URI"] = _ORIGINAL_URL.replace(
                                    "sesSeed", "sesOther"
                                )

                    if problem is None:
                        observe()
                    else:
                        with self.assertRaises(ax.WindowUnverified):
                            observe()


if __name__ == "__main__":
    unittest.main()

"""Closed AX and action-order regressions for stock Storage inventory."""

from time import monotonic
import unittest
from unittest.mock import patch

from test_studio_manager_panel_exercise import (
    _case,
    _node,
    _panel,
    _receipt,
    _WINDOW,
    _POINTS,
    _RESULT,
)
from test_studio_stock_window import _NATIVE_ORIGIN, _ORIGINAL, _ORIGINAL_URL, _ref
from tools.studio_installed_fixture import (
    foreground_clicks,
    manager_panel_exercise as manager,
    manager_storage_refresh as storage,
    stock_window as ax,
    xorg_click_scope,
)


_POINT = (100, 125)
_REFRESH = _ref("storage_control_0")
_MEASURE = _ref("storage_control_1")
_NOTICE = _ref("storage_notice_text")
_ROWS = (
    ("Reading", "Value"),
    *zip(
        storage._READINGS,
        (
            "2026-01-02 14:20:03.000001 UTC",
            "Present",
            "Present",
            "Unknown",
            "Unknown",
            "Unknown",
            "Unknown",
        ),
        strict=True,
    ),
)


def _render(tree, *, measure=False, wrapped=True):
    card = _ref("storage_card")
    parent = _RESULT
    if not wrapped:
        tree.children[card].remove(_RESULT)
        parent = card
    else:
        parent = _node(
            tree,
            "storage_scroll",
            "div",
            "section",
            parent=parent,
            css_class="workspace-manager-table-scroll",
        )
    table = _node(
        tree,
        "storage_table",
        "table",
        "table",
        parent=parent,
        css_class="workspace-manager-table",
        label="Workspace storage snapshot",
    )
    if wrapped:
        parents = (
            _node(tree, "storage_thead", "thead", "section", parent=table),
            _node(tree, "storage_tbody", "tbody", "section", parent=table),
        )
    else:
        parents = table, table
    for index, (title, value) in enumerate(_ROWS):
        if measure and index == len(_ROWS) - 1:
            value = "32 B"
        row = _node(
            tree,
            f"row_{index}",
            "tr",
            "table row",
            parent=parents[bool(index)],
        )
        _node(
            tree,
            f"heading_{index}",
            "th",
            "row header" if index else "column header",
            label=title,
            parent=row,
        )
        _node(
            tree,
            f"reading_{index}",
            "td" if index else "th",
            "table cell" if index else "column header",
            label=value,
            parent=row,
        )
    tree.names[_NOTICE] = storage._DONE


class StockStorageRefreshTests(unittest.TestCase):
    def test_broker_role_requires_exact_inventory_hit_before_dispatch(self):
        with _case() as (tree, tab, replies, _, _, _, _):
            _panel(tree, "Storage")
            target = _receipt(_POINT).target
            deadline = monotonic() + 3
            with patch.object(ax._Read, "at_point", return_value=_REFRESH) as point:
                path = xorg_click_scope._role_hit(
                    tab,
                    target,
                    storage.ROLE,
                    deadline,
                    _NATIVE_ORIGIN,
                    "sesSeed",
                )
                self.assertIn(_REFRESH, path)
                point.return_value = _MEASURE
                with self.assertRaises(ax.WindowUnverified):
                    xorg_click_scope._role_hit(
                        tab,
                        target,
                        storage.ROLE,
                        deadline,
                        _NATIVE_ORIGIN,
                        "sesSeed",
                    )
                point.return_value = _REFRESH
                replies[_ORIGINAL, "URI"] = _ORIGINAL_URL.replace("sesSeed", "sesOther")
                with self.assertRaises(ax.WindowUnverified):
                    xorg_click_scope._role_hit(
                        tab,
                        target,
                        storage.ROLE,
                        deadline,
                        _NATIVE_ORIGIN,
                        "sesSeed",
                    )

    def test_original_tab_scope_reads_inventory_once_before_next_panel(self):
        for problem in (
            None,
            "flattened",
            "measured",
            "unacknowledged",
            "replaced",
            "skipped",
        ):
            with (
                self.subTest(problem=problem),
                _case() as (tree, _, _, clicks, held, _, _),
            ):
                plan = manager.ManagerPanelPlan(_POINTS, storage_refresh_point=_POINT)
                self.assertEqual(plan.actions()[-2], (storage.ROLE, _POINT))
                labels = {
                    "open-sessions": "Sessions",
                    "open-logs": "Logs",
                    "open-storage": "Storage",
                    "open-terminals": "Terminals",
                }
                deadline = monotonic() + 4

                def navigate(role, point, *, deadline):
                    _panel(tree, labels[role])
                    return _receipt(point)

                def refresh(point, *, window, deadline):
                    self.assertEqual((point, window), (_POINT, _WINDOW))
                    if problem != "unacknowledged":
                        _render(
                            tree,
                            measure=problem == "measured",
                            wrapped=problem != "flattened",
                        )
                    if problem == "replaced":
                        _panel(tree, "Logs")
                    return _receipt(point)

                with (
                    patch.object(
                        foreground_clicks.ForegroundClicks,
                        "click",
                        side_effect=navigate,
                    ),
                    patch.object(
                        foreground_clicks.ForegroundClicks,
                        "storage_refresh",
                        side_effect=refresh,
                    ) as dispatch,
                    patch.object(storage, "_WAIT", 0.15),
                ):
                    if problem in (None, "flattened"):
                        with manager.bind_manager_panels(
                            clicks, held, plan, window=_WINDOW, deadline=deadline
                        ) as views:
                            for role in tuple(labels)[:3]:
                                views.open_next(role, deadline=deadline)
                            views.refresh_storage(deadline=deadline)
                            views.open_next("open-terminals", deadline=deadline)
                        dispatch.assert_called_once()
                    else:
                        with self.assertRaises(ax.WindowUnverified):
                            with manager.bind_manager_panels(
                                clicks, held, plan, window=_WINDOW, deadline=deadline
                            ) as views:
                                for role in tuple(labels)[:3]:
                                    views.open_next(role, deadline=deadline)
                                if problem == "skipped":
                                    views.open_next("open-terminals", deadline=deadline)
                                else:
                                    views.refresh_storage(deadline=deadline)
                        if problem == "skipped":
                            dispatch.assert_not_called()
                        else:
                            with self.assertRaises(ax.WindowUnverified):
                                views.refresh_storage(deadline=deadline)
                            dispatch.assert_called_once()


if __name__ == "__main__":
    unittest.main()

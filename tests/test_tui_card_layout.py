"""Synthetic layout and explicit-action contracts for the card dashboard."""

import asyncio
import copy
from contextlib import ExitStack
import importlib.util
import unittest

try:
    from tui_test_support import FastAsyncioTestCase
except ImportError:
    from tests.tui_test_support import FastAsyncioTestCase
from unittest.mock import patch

AVAILABLE = all(importlib.util.find_spec(name) for name in ("textual", "pyte"))
if AVAILABLE:
    from oc_box.tui import DemoBackend
    from oc_box.tui_app import DashboardApp
    from oc_box.tui_logs import LogEntry
    from oc_box.tui_status import BoxedCollapsible
    from textual.screen import Screen
    from textual.widgets import (
        Button,
        Collapsible,
        DataTable,
        Input,
        Select,
        Static,
        TabbedContent,
    )


if AVAILABLE:

    class TwoWorkspaces(DemoBackend):
        def __init__(self):
            self.samples = self.log_samples = 0

        def collect(self, *, scan_storage=False):
            self.samples += 1
            report = super().collect(scan_storage=scan_storage)
            second = copy.deepcopy(report["workspaces"][0])
            second.update(
                workspace_id="b" * 32, project="/projects/second", state="stopped"
            )
            second["metrics"] = None
            report["workspaces"].append(second)
            return report

        def logs(self, workspace=None):
            self.log_samples += 1
            return super().logs(workspace)


@unittest.skipUnless(AVAILABLE, "optional dashboard dependencies unavailable")
class CardLayoutTests(FastAsyncioTestCase):
    def test_workspace_cells_keep_invalid_and_stopped_metrics_unknown(self):
        for value in (None, True, False, float("nan"), float("inf"), -1, "16"):
            with self.subTest(value=repr(value)):
                self.assertEqual(DashboardApp._display_bytes(value), "n/a")
                self.assertEqual(
                    DashboardApp._workspace_cpu(
                        {"state": "running", "metrics": {"cpu_percent": value}}
                    ),
                    "n/a",
                )
        self.assertEqual(DashboardApp._display_bytes(0), "0 B")
        self.assertEqual(
            DashboardApp._workspace_cpu(
                {"state": "stopped", "metrics": {"cpu_percent": 42}}
            ),
            "n/a",
        )

    async def ready(self, app, pilot):
        await app.workers.wait_for_complete()
        await pilot.pause()

    def fully_visible(self, app, widget):
        region = app.screen.find_widget(widget)
        self.assertEqual(region.region.intersection(region.clip), region.region)

    async def test_wide_navigation_and_compact_picker_keep_sections_and_demo_factory(
        self,
    ):
        backend = TwoWorkspaces()
        app = DashboardApp(backend, demo=True, read_only=True)
        sections = (
            "status",
            "settings",
            "sessions",
            "terminals",
            "logs",
            "storage",
            "backups",
            "factory",
        )
        with patch.object(app, "_tick"):
            async with app.run_test(size=(140, 44)) as pilot:
                await self.ready(app, pilot)
                self.assertEqual(app.theme, "oc-box-navy")
                self.assertEqual(
                    tuple(button.id for button in app.query(".nav-choice")),
                    tuple(f"nav-{key}" for key in sections),
                )
                self.assertFalse(app.query_one("#section-picker").display)
                self.assertTrue(app.query_one("#sidebar").display)
                for label, key in app.SECTIONS:
                    await pilot.click(f"#nav-{key}")
                    await pilot.pause()
                    self.assertEqual(
                        app.query_one("#content", TabbedContent).active, key
                    )
                    self.assertTrue(app.query_one(f"#nav-{key}").has_class("-selected"))
                self.assertIn(
                    "not part of the synthetic demo",
                    str(app.query_one("#orch-summary", Static).content),
                )
                for size in ((80, 24), (100, 30)):
                    await pilot.resize_terminal(*size)
                    await pilot.pause()
                    self.assertFalse(app.query_one("#sidebar").display)
                    picker = app.query_one("#section-picker", Select)
                    self.assertTrue(picker.display)
                    self.fully_visible(app, picker)
                    self.fully_visible(app, app.query_one("#workspace-picker"))
                    self.fully_visible(app, app.query_one("#log-search"))
                    for _, key in app.SECTIONS:
                        picker.value = key
                        await pilot.pause()
                        self.assertEqual(app.query_one("#content").active, key)
                self.assertIsNone(app.catalog)
                self.assertEqual((backend.samples, backend.log_samples), (1, 1))

    async def test_workspace_picker_changes_context_without_native_connection(self):
        backend = TwoWorkspaces()
        app = DashboardApp(backend, demo=True, read_only=True)
        with patch.object(app, "_tick"):
            async with app.run_test(size=(140, 44)) as pilot:
                await self.ready(app, pilot)
                initial = (backend.samples, backend.log_samples)
                app.action_tab("sessions")
                with patch.object(app, "connect_sessions") as connect:
                    app.query_one("#workspace-picker", Select).value = "b" * 32
                    await pilot.pause()
                self.assertEqual(app.selected, "b" * 32)
                self.assertEqual(app.query_one("#content").active, "sessions")
                self.assertEqual(app.query_one("#workspaces", DataTable).cursor_row, 1)
                self.assertIn("second", str(app.query_one("#nav-context").render()))
                self.assertEqual((backend.samples, backend.log_samples), initial)
                connect.assert_not_called()
                self.assertTrue(app.query_one("#delete", Button).disabled)
                self.assertTrue(app.query_one("#terminal-owner", Button).disabled)

    async def test_short_wide_terminal_keeps_every_section_reachable(self):
        app = DashboardApp(TwoWorkspaces(), demo=True, read_only=True)
        with patch.object(app, "_tick"):
            async with app.run_test(size=(140, 24)) as pilot:
                await self.ready(app, pilot)
                self.assertTrue(app._compact_layout)
                self.assertFalse(app.query_one("#sidebar").display)
                picker = app.query_one("#section-picker", Select)
                self.fully_visible(app, picker)
                for _, key in app.SECTIONS:
                    picker.value = key
                    for _ in range(10):
                        await pilot.pause()
                        if app.query_one("#content").active == key:
                            break
                    self.assertEqual(app.query_one("#content").active, key)
                await pilot.resize_terminal(140, 44)
                await pilot.pause()
                last = app.query_one("#nav-backups", Button)
                self.fully_visible(app, last)
                hit, _ = app.screen.get_widget_at(last.region.x + 3, last.region.y)
                self.assertIs(hit, last, "Context card must not cover navigation")

    async def test_unchanged_reports_preserve_picker_options_and_selected_identity(
        self,
    ):
        backend = TwoWorkspaces()
        app = DashboardApp(backend, demo=True, read_only=True)
        with patch.object(app, "_tick"):
            async with app.run_test(size=(140, 44)) as pilot:
                await self.ready(app, pilot)
                picker = app.query_one("#workspace-picker", Select)
                picker.value = "b" * 32
                await pilot.pause()
                report = copy.deepcopy(app.report)
                with patch.object(
                    picker, "set_options", wraps=picker.set_options
                ) as options:
                    for _ in range(5):
                        app._apply_report(copy.deepcopy(report), False)
                    await pilot.pause()
                options.assert_not_called()
                self.assertEqual((app.selected, picker.value), ("b" * 32, "b" * 32))
                self.assertEqual(app.query_one("#workspaces").row_count, 2)

    async def test_inspector_resizes_without_weakening_details_or_mode(self):
        app = DashboardApp(TwoWorkspaces(), demo=True, read_only=True)
        with patch.object(app, "_tick"):
            async with app.run_test(size=(140, 44)) as pilot:
                await self.ready(app, pilot)
                inspector = app.query_one("#workspace-inspector", Collapsible)
                table = app.query_one("#workspace-card")
                self.assertFalse(inspector.collapsed)
                self.assertGreater(inspector.region.x, table.region.x)
                self.assertEqual(len(app.query_one("#workspaces").columns), 6)
                await pilot.resize_terminal(80, 24)
                await pilot.pause()
                self.assertTrue(inspector.collapsed)
                self.assertEqual(inspector.region.x, table.region.x)
                button = app.query_one("#scan-storage")
                inspector.collapsed = False

                # Expansion relayout and the title's automatic scroll are
                # deferred; wait for real compositor geometry before testing
                # whether the action can be brought fully into view.
                async def reveal_scan():
                    while True:
                        await pilot.pause(0.01)
                        if button.region:
                            geometry = app.screen.find_widget(button)
                            if (
                                geometry.region.intersection(geometry.clip)
                                == geometry.region
                            ):
                                return
                            button.scroll_visible(animate=False)

                try:
                    await asyncio.wait_for(reveal_scan(), timeout=3)
                except asyncio.TimeoutError:
                    self.fail(
                        "The storage scan action remained clipped after expansion."
                    )
                self.fully_visible(app, button)
                self.assertTrue(app.read_only)
                self.assertIsNone(app.catalog)

    async def test_private_shield_rejects_context_and_navigation_changes(self):
        app = DashboardApp(TwoWorkspaces(), demo=True, read_only=True)
        with patch.object(app, "_tick"):
            async with app.run_test(size=(140, 44)) as pilot:
                await self.ready(app, pilot)
                selected = app.selected
                app._private_interaction = True
                with patch.object(app, "connect_sessions") as connect:
                    app.query_one("#workspace-picker", Select).value = "b" * 32
                    app.query_one("#section-picker", Select).value = "logs"
                    await pilot.pause()
                self.assertEqual(app.selected, selected)
                self.assertEqual(app.query_one("#workspace-picker").value, selected)
                self.assertEqual(app.query_one("#content").active, "status")
                self.assertEqual(app.query_one("#section-picker").value, "status")
                self.assertFalse(app.check_action("tab", ("logs",)))
                connect.assert_not_called()
                app._private_interaction = False

    def assert_picker_events_ignored(self, app, events, *, no_queries=False):
        selected, catalog = app.selected, app.catalog
        samples = (app.backend.samples, app.backend.log_samples)
        with ExitStack() as stack:
            calls = [
                stack.enter_context(patch.object(app, name))
                for name in (
                    "_clipboard_private",
                    "_sync_workspace_picker",
                    "_sync_navigation",
                    "_choose_workspace",
                    "_session_source_changed",
                    "action_tab",
                    "connect_sessions",
                    "pop_screen",
                )
            ]
            stack.enter_context(
                patch.object(app, "query_one", side_effect=AssertionError("late query"))
            )
            if no_queries:
                stack.enter_context(
                    patch.object(app, "query", side_effect=AssertionError("late query"))
                )
            for event in events:
                with self.subTest(picker=event.select.id):
                    app.on_select_changed(event)
            for call in calls:
                call.assert_not_called()
        self.assertEqual(app.selected, selected)
        self.assertIs(app.catalog, catalog)
        self.assertEqual((app.backend.samples, app.backend.log_samples), samples)

    async def test_picker_event_lifetime_matrix_ignores_detach_and_shutdown(self):
        app = DashboardApp(TwoWorkspaces(), demo=True, read_only=True)
        retained = []
        with patch.object(app, "_tick"):
            async with app.run_test(size=(140, 44)) as pilot:
                await self.ready(app, pilot)
                for picker_id in ("workspace-picker", "section-picker"):
                    picker = app.query_one(f"#{picker_id}", Select)
                    self.assertTrue(picker.is_attached)
                    retained.append(Select.Changed(picker, picker.value))
                    await picker.remove()
                    self.assertFalse(picker.is_attached)
                app._private_interaction = True
                self.assertTrue(app.is_running)
                self.assert_picker_events_ignored(app, retained, no_queries=True)
            self.assertFalse(app.is_running)
            self.assert_picker_events_ignored(app, retained, no_queries=True)

    async def test_picker_event_admission_matrix_ignores_stale_unmounted_missing_root(
        self,
    ):
        for state in ("stale value", "unmounted source", "missing root"):
            with self.subTest(state=state):
                app = DashboardApp(TwoWorkspaces(), demo=True, read_only=True)
                with patch.object(app, "_tick"):
                    async with app.run_test(size=(140, 44)) as pilot:
                        await self.ready(app, pilot)
                        events = []
                        for picker_id, stale in (
                            ("workspace-picker", "b" * 32),
                            ("section-picker", "logs"),
                        ):
                            picker = app.query_one(f"#{picker_id}", Select)
                            events.append(
                                Select.Changed(
                                    picker,
                                    stale if state == "stale value" else picker.value,
                                )
                            )
                        if state == "missing root":
                            await app.query_one("#content").remove()
                        app._private_interaction = True
                        with ExitStack() as stack:
                            if state == "unmounted source":
                                stack.enter_context(
                                    patch.object(app, "is_mounted", return_value=False)
                                )
                            self.assert_picker_events_ignored(
                                app, events, no_queries=state != "missing root"
                            )

    async def test_picker_event_source_matrix_ignores_attached_foreign_same_ids(self):
        app = DashboardApp(TwoWorkspaces(), demo=True, read_only=True)
        with patch.object(app, "_tick"):
            async with app.run_test(size=(140, 44)) as pilot:
                await self.ready(app, pilot)
                app._private_interaction = True
                foreign_screen = Screen()
                await app.push_screen(foreign_screen)
                events = []
                for picker_id, value in (
                    ("workspace-picker", "b" * 32),
                    ("section-picker", "logs"),
                ):
                    foreign = Select([(value, value)], value=value, id=picker_id)
                    with foreign.prevent(Select.Changed):
                        await foreign_screen.mount(foreign)
                        await pilot.pause()
                    self.assertTrue(foreign.is_attached)
                    self.assertTrue(app.is_mounted(foreign))
                    self.assertIsNot(app.query_one(f"#{picker_id}"), foreign)
                    events.append(Select.Changed(foreign, value))
                self.assert_picker_events_ignored(app, events)

    async def test_current_picker_private_event_matrix_restores_below_modal(self):
        app = DashboardApp(TwoWorkspaces(), demo=True, read_only=True)
        with patch.object(app, "_tick"):
            async with app.run_test(size=(140, 44)) as pilot:
                await self.ready(app, pilot)
                selected = app.selected
                private_screen = Screen()
                private_screen.PRIVATE_INPUT = True
                await app.push_screen(private_screen)
                for picker_id, value, original, restore in (
                    ("workspace-picker", "b" * 32, selected, "_sync_workspace_picker"),
                    ("section-picker", "logs", "status", "_sync_navigation"),
                ):
                    with self.subTest(picker=picker_id):
                        picker = app.query_one(f"#{picker_id}", Select)
                        self.assertIsNot(picker.screen, app.screen)
                        with picker.prevent(Select.Changed):
                            picker.value = value
                        with (
                            patch.object(
                                app, restore, wraps=getattr(app, restore)
                            ) as reset,
                            patch.object(app, "_session_source_changed") as source,
                            patch.object(app, "connect_sessions") as connect,
                        ):
                            app.on_select_changed(Select.Changed(picker, value))
                        reset.assert_called_once()
                        source.assert_not_called()
                        connect.assert_not_called()
                        self.assertEqual(picker.value, original)
                        self.assertEqual(app.selected, selected)
                        self.assertEqual(app.query_one("#content").active, "status")
                        self.assertIsNone(app.catalog)

    async def test_empty_inventory_keeps_host_controls_and_navigation_available(self):
        class Empty(DemoBackend):
            def collect(self, **kwargs):
                report = super().collect(**kwargs)
                report["workspaces"] = []
                return report

        app = DashboardApp(Empty(), demo=True, read_only=True)
        with patch.object(app, "_tick"):
            async with app.run_test(size=(80, 24)) as pilot:
                await self.ready(app, pilot)
                self.assertTrue(app.query_one("#workspace-picker").disabled)
                self.assertEqual(app.query_one("#workspaces").row_count, 0)
                app.query_one("#section-picker", Select).value = "settings"
                await pilot.pause()
                self.assertEqual(app.query_one("#content").active, "settings")
                self.assertTrue(app.query_one("#pref-auto-refresh").value)
                self.assertTrue(app._settings_snapshot()["auto_refresh"])
                self.assertIsNone(app.catalog)

    async def test_status_panels_adapt_on_the_fly_without_empty_spaces(self):
        class AdaptiveBackend(TwoWorkspaces):
            def collect(self, *, scan_storage=False):
                report = super().collect(scan_storage=scan_storage)
                first = report["workspaces"][0]
                first["started_at"] = "2026-01-01T00:00:00Z"
                first["pressure"] = {
                    "version": 1,
                    "container": first["container_id"],
                    "started_at": first["started_at"],
                    "observed_at": 1767225660,
                    "status": "warning",
                    "resources": {
                        "tasks": {
                            "used": 25,
                            "limit": 256,
                            "limit_kind": "finite",
                            "headroom": 231,
                            "peak": 30,
                            "denials": 0,
                            "level": "healthy",
                        },
                        "cpu": {
                            "used": 500,
                            "limit": 4000,
                            "limit_kind": "finite",
                            "headroom": 3500,
                            "peak": None,
                            "denials": None,
                            "level": "healthy",
                        },
                        "memory": {
                            "used": 2 * 1024**3,
                            "limit": 8 * 1024**3,
                            "limit_kind": "finite",
                            "headroom": 6 * 1024**3,
                            "peak": 3 * 1024**3,
                            "denials": 0,
                            "level": "warning",
                        },
                        "swap": {
                            "used": 0,
                            "limit": None,
                            "limit_kind": "unlimited",
                            "headroom": None,
                            "peak": None,
                            "denials": None,
                            "level": "unavailable",
                        },
                    },
                }
                return report

            def logs(self, workspace=None):
                self.log_samples += 1
                return [
                    LogEntry(
                        f"2026-01-01T12:00:{i:02d}Z",
                        "oc-box",
                        "info",
                        f"Synthetic event #{i:02d}",
                    )
                    for i in range(1, 25)
                ]

        app = DashboardApp(AdaptiveBackend(), demo=True, read_only=True)
        with patch.object(app, "_tick"):
            async with app.run_test(size=(140, 44)) as pilot:
                await self.ready(app, pilot)
                dashboard = app.query_one("#status-dashboard")
                ws_card = app.query_one("#workspace-card")
                table = app.query_one("#workspaces", DataTable)
                inspector = app.query_one("#workspace-inspector", Collapsible)
                pressure = app.query_one("#workspace-pressure", BoxedCollapsible)
                details = app.query_one("#workspace-details", BoxedCollapsible)
                activity_card = app.query_one("#activity-card")
                activity = app.query_one("#overview-activity", Static)

                # Wide default: both Resource pressure and Workspace details start open
                # side-by-side at matched height, with rounded Selected-workspace borders.
                self.assertEqual(ws_card.region.height, inspector.region.height)
                self.assertFalse(pressure.collapsed)
                self.assertFalse(details.collapsed)
                self.assertEqual(pressure.region.y, details.region.y)
                self.assertEqual(pressure.region.height, details.region.height)
                self.assertGreater(details.region.x, pressure.region.right)
                self.assertFalse(table.show_horizontal_scrollbar)
                self.assertLessEqual(
                    table.virtual_size.width, table.scrollable_content_region.width
                )
                self.assertTrue(
                    app.query_one("#workspace-pressure CollapsibleTitle")
                    .render()
                    .plain.startswith("╭─ ▼ Resource pressure ")
                )
                self.assertTrue(
                    app.query_one("#workspace-details CollapsibleTitle")
                    .render()
                    .plain.startswith("╭─ ▼ Workspace details and mounts ")
                )

                # Resizing to 180x55 keeps both default-open side-by-side and fills bottom cleanly.
                await pilot.resize_terminal(180, 55)
                await pilot.pause()
                await pilot.pause()
                self.assertFalse(pressure.collapsed)
                self.assertFalse(details.collapsed)
                self.assertEqual(pressure.region.y, details.region.y)
                self.assertEqual(pressure.region.height, details.region.height)
                self.assertEqual(activity_card.region.bottom, dashboard.region.bottom)
                self.assertFalse(table.show_horizontal_scrollbar)
                self.assertLessEqual(
                    table.virtual_size.width, table.scrollable_content_region.width
                )

                # Collapsing both yields 2-row side-by-side headers and grows retained activity.
                await pilot.resize_terminal(140, 44)
                await pilot.pause()
                await pilot.pause()
                pressure.collapsed = True
                details.collapsed = True
                await pilot.pause()
                await pilot.pause()
                self.assertEqual(pressure.region.y, details.region.y)
                self.assertGreater(details.region.x, pressure.region.right)
                self.assertEqual(pressure.region.height, 2)
                self.assertEqual(details.region.height, 2)
                self.assertEqual(activity_card.region.bottom, dashboard.region.bottom)
                self.assertTrue(
                    app.query_one("#workspace-pressure CollapsibleTitle")
                    .render()
                    .plain.startswith("╭─ ▶ Resource pressure ")
                )
                self.assertTrue(
                    app.query_one("#workspace-details CollapsibleTitle")
                    .render()
                    .plain.startswith("╭─ ▶ Workspace details and mounts ")
                )
                rows_140 = len(activity.render().plain.splitlines())

                # Resizing taller grows retained activity to fill viewport with more rows.
                await pilot.resize_terminal(180, 55)
                await pilot.pause()
                await pilot.pause()
                self.assertEqual(activity_card.region.bottom, dashboard.region.bottom)
                rows_180 = len(activity.render().plain.splitlines())
                self.assertGreater(rows_180, rows_140)
                self.assertFalse(table.show_horizontal_scrollbar)
                self.assertLessEqual(
                    table.virtual_size.width, table.scrollable_content_region.width
                )

                # Expanding only Resource pressure stacks full-width and shrinks activity.
                pressure.collapsed = False
                await pilot.pause()
                await pilot.pause()
                self.assertEqual(
                    pressure.region.width, dashboard.scrollable_content_region.width
                )
                self.assertEqual(details.region.y, pressure.region.bottom)
                self.assertEqual(activity_card.region.bottom, dashboard.region.bottom)
                self.assertLess(activity_card.region.height, 20)

                # Expanding only Workspace details stacks full-width too.
                pressure.collapsed = True
                details.collapsed = False
                await pilot.pause()
                await pilot.pause()
                self.assertEqual(
                    details.region.width, dashboard.scrollable_content_region.width
                )
                self.assertEqual(details.region.y, pressure.region.bottom)
                self.assertEqual(activity_card.region.bottom, dashboard.region.bottom)

                # Expanding both for a running workspace places them side-by-side at matched height.
                pressure.collapsed = False
                await pilot.pause()
                await pilot.pause()
                self.assertEqual(pressure.region.y, details.region.y)
                self.assertEqual(pressure.region.height, details.region.height)
                self.assertEqual(activity_card.region.bottom, dashboard.region.bottom)

                # Switching to a stopped workspace (1-line pressure) stacks them cleanly.
                app.query_one("#workspace-picker", Select).value = "b" * 32
                await pilot.pause()
                await pilot.pause()
                self.assertEqual(
                    pressure.region.width, dashboard.scrollable_content_region.width
                )
                self.assertEqual(pressure.region.height, 3)
                self.assertEqual(details.region.y, pressure.region.bottom)
                self.assertEqual(activity_card.region.bottom, dashboard.region.bottom)

                # Entering compact mode auto-collapses both panels (matching inspector)
                # and fills the compact viewport without empty bottom space.
                await pilot.resize_terminal(90, 28)
                await pilot.pause()
                await pilot.pause()
                self.assertTrue(inspector.collapsed)
                self.assertTrue(pressure.collapsed)
                self.assertTrue(details.collapsed)
                self.assertTrue(activity_card.display)
                self.assertEqual(activity_card.region.bottom, dashboard.region.bottom)

                pressure.collapsed = False
                await pilot.pause()
                await pilot.pause()
                if activity_card.display:
                    self.assertEqual(
                        activity_card.region.bottom, dashboard.region.bottom
                    )
                else:
                    self.assertEqual(details.region.bottom, dashboard.region.bottom)
                pressure.collapsed = True
                await pilot.pause()
                await pilot.pause()

                await pilot.resize_terminal(80, 24)
                await pilot.pause()
                await pilot.pause()
                self.assertFalse(activity_card.display)
                self.assertEqual(details.region.bottom, dashboard.region.bottom)

                # Returning from compact to wide restores the pre-compact open panels.
                await pilot.resize_terminal(180, 55)
                await pilot.pause()
                await pilot.pause()
                self.assertFalse(inspector.collapsed)
                self.assertFalse(pressure.collapsed)
                self.assertFalse(details.collapsed)
                self.assertEqual(ws_card.region.height, inspector.region.height)
                host_cards = app.query_one("#system-report")
                self.assertEqual(
                    host_cards.region.height,
                    len(host_cards.render().plain.splitlines()),
                )
                self.assertEqual(activity_card.region.bottom, dashboard.region.bottom)

    async def test_wide_threshold_many_workspaces_and_session_lease_keep_layout_flush(
        self,
    ):
        from types import SimpleNamespace

        class ManyWorkspaces(DemoBackend):
            def collect(self, *, scan_storage=False):
                report = super().collect(scan_storage=scan_storage)
                template = report["workspaces"][0]
                report["workspaces"] = []
                for index in range(25):
                    item = copy.deepcopy(template)
                    item.update(
                        workspace_id=f"{index + 1:032x}",
                        project=f"/synthetic/long-project-name-{index:02}",
                        mounts=[
                            {
                                "source": f"/host/very/long/path/workspace-{index:02}",
                                "destination": f"/container/very/long/path/workspace-{index:02}",
                                "writable": True,
                                "type": "bind",
                            }
                        ],
                    )
                    report["workspaces"].append(item)
                return report

        app = DashboardApp(ManyWorkspaces(), demo=True, read_only=True)
        with patch.object(app, "_tick"):
            async with app.run_test(size=(118, 38)) as pilot:
                await self.ready(app, pilot)
                table = app.query_one("#workspaces", DataTable)
                ws_card = app.query_one("#workspace-card")
                inspector = app.query_one("#workspace-inspector", Collapsible)
                pressure = app.query_one("#workspace-pressure", BoxedCollapsible)
                details = app.query_one("#workspace-details", BoxedCollapsible)
                dashboard = app.query_one("#status-dashboard")
                activity_card = app.query_one("#activity-card")

                # Default open panels keep Workspaces free of horizontal scrollbars across wide thresholds.
                self.assertFalse(pressure.collapsed)
                self.assertFalse(details.collapsed)
                for size in ((118, 38), (120, 40), (130, 40), (140, 44)):
                    with self.subTest(size=size, panels="open"):
                        await pilot.resize_terminal(*size)
                        await pilot.pause()
                        await pilot.pause()
                        self.assertFalse(table.show_horizontal_scrollbar)
                        self.assertLessEqual(
                            table.virtual_size.width,
                            table.scrollable_content_region.width,
                        )
                        self.assertEqual(ws_card.region.height, inspector.region.height)

                # Collapsed panels also keep Workspaces flush and Activity aligned to dashboard bottom.
                pressure.collapsed = True
                details.collapsed = True
                await pilot.pause()
                await pilot.pause()
                for size in ((118, 38), (120, 40), (130, 40), (140, 44)):
                    with self.subTest(size=size, panels="collapsed"):
                        await pilot.resize_terminal(*size)
                        await pilot.pause()
                        await pilot.pause()
                        self.assertFalse(table.show_horizontal_scrollbar)
                        self.assertLessEqual(
                            table.virtual_size.width,
                            table.scrollable_content_region.width,
                        )
                        self.assertEqual(ws_card.region.height, inspector.region.height)
                        self.assertEqual(
                            activity_card.region.bottom, dashboard.region.bottom
                        )

                # Connecting a workspace session source while Status is active wraps
                # #workspace-source-context and keeps Workspaces height-matched.
                app.catalog = SimpleNamespace(
                    origin="workspace",
                    store="a" * 64,
                )
                app._render_sessions()
                await pilot.pause()
                await pilot.pause()
                self.assertEqual(ws_card.region.height, inspector.region.height)
                self.assertEqual(activity_card.region.bottom, dashboard.region.bottom)

    async def test_empty_inventory_wide_shrinks_workspace_card_to_match_inspector(self):
        class EmptyWide(DemoBackend):
            def collect(self, **kwargs):
                report = super().collect(**kwargs)
                report["workspaces"] = []
                return report

        app = DashboardApp(EmptyWide(), demo=True, read_only=True)
        with patch.object(app, "_tick"):
            async with app.run_test(size=(140, 44)) as pilot:
                await self.ready(app, pilot)
                ws_card = app.query_one("#workspace-card")
                inspector = app.query_one("#workspace-inspector", Collapsible)
                activity_card = app.query_one("#activity-card")
                dashboard = app.query_one("#status-dashboard")
                self.assertEqual(ws_card.region.height, inspector.region.height)
                self.assertEqual(ws_card.region.height, 7)
                self.assertFalse(
                    app.query_one("#workspace-pressure", BoxedCollapsible).collapsed
                )
                self.assertFalse(
                    app.query_one("#workspace-details", BoxedCollapsible).collapsed
                )
                self.assertEqual(activity_card.region.bottom, dashboard.region.bottom)

    async def test_compact_launch_opens_panels_on_widening_and_preserves_wide_folds(
        self,
    ):
        from oc_box.tui_settings import SettingsPanel
        from textual.widgets import Switch

        app = DashboardApp(TwoWorkspaces(), demo=True, read_only=True)
        with patch.object(app, "_tick"):
            async with app.run_test(size=(80, 24)) as pilot:
                await self.ready(app, pilot)
                pressure = app.query_one("#workspace-pressure", BoxedCollapsible)
                details = app.query_one("#workspace-details", BoxedCollapsible)
                panel = app.query_one(SettingsPanel)
                self.assertTrue(pressure.collapsed)
                self.assertTrue(details.collapsed)
                self.assertFalse(panel.values["details"])

                # Resizing within compact mode must not re-collapse manually expanded panels.
                pressure.collapsed = False
                details.collapsed = False
                await pilot.pause()
                await pilot.resize_terminal(100, 30)
                await pilot.pause()
                self.assertFalse(pressure.collapsed)
                self.assertFalse(details.collapsed)

                # Reset back to compact collapsed, then widen: compact launch opens both by default
                # and syncs a clean SettingsPanel.
                pressure.collapsed = True
                details.collapsed = True
                await pilot.pause()
                await pilot.resize_terminal(140, 44)
                await pilot.pause()
                await pilot.pause()
                self.assertFalse(pressure.collapsed)
                self.assertFalse(details.collapsed)
                self.assertTrue(panel.values["details"])
                self.assertTrue(panel.query_one("#pref-details", Switch).value)

                # A dirty SettingsPanel draft must not be overwritten by layout transitions.
                interval_field = panel.query_one("#pref-interval", Input)
                interval_field.value = "17"
                await pilot.pause()
                self.assertTrue(panel.dirty)
                await pilot.resize_terminal(80, 24)
                await pilot.pause()
                self.assertEqual(interval_field.value, "17")
                self.assertTrue(panel.dirty)
                panel.load_values(app._settings_snapshot())
                await pilot.pause()
                self.assertFalse(panel.dirty)

                # Applying an unrelated setting while compact preserves wide-open details on widening.
                app.apply_settings({**app._settings_snapshot(), "interval": 5})
                await pilot.pause()
                await pilot.resize_terminal(140, 44)
                await pilot.pause()
                self.assertEqual(app._settings_snapshot()["interval"], 5)
                self.assertFalse(pressure.collapsed)
                self.assertFalse(details.collapsed)

                # A user's explicit fold in wide mode survives a compact round-trip.
                details.collapsed = True
                await pilot.pause()
                await pilot.resize_terminal(80, 24)
                await pilot.pause()
                self.assertTrue(pressure.collapsed)
                self.assertTrue(details.collapsed)
                await pilot.resize_terminal(140, 44)
                await pilot.pause()
                self.assertFalse(pressure.collapsed)
                self.assertTrue(details.collapsed)

                # Explicitly re-enabling details via Reset-to-defaults + Apply while compact
                # overrides a prior wide fold when widening back.
                await pilot.resize_terminal(80, 24)
                await pilot.pause()
                app.action_settings()
                await pilot.pause()
                await pilot.click("#preferences-reset")
                await pilot.pause()
                self.assertTrue(panel.query_one("#pref-details", Switch).value)
                await pilot.click("#preferences-apply")
                await pilot.pause()
                self.assertFalse(details.collapsed)
                await pilot.resize_terminal(140, 44)
                await pilot.pause()
                self.assertFalse(pressure.collapsed)
                self.assertFalse(details.collapsed)

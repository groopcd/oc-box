"""Headless tests for pressure views over synthetic Status snapshots."""

import copy
import importlib.util
import re
import unittest

try:
    from tui_test_support import FastAsyncioTestCase
except ImportError:
    from tests.tui_test_support import FastAsyncioTestCase
from unittest.mock import patch

AVAILABLE = all(importlib.util.find_spec(name) for name in ("textual", "pyte"))
if AVAILABLE:
    from rich.cells import cell_len
    from textual.widgets import Button, Collapsible, DataTable, Select

    from oc_box.tui import DemoBackend
    from oc_box.tui_app import DashboardApp, FleetPressure
    from oc_box.tui_status import PressureDetails, _pressure_rows, pressure_status

GIB = 1024**3
STARTED = "2026-01-01T00:00:00Z"
OBSERVED = 1767225660


def workspace_id(index):
    return f"{index:08x}" + "0" * 24


def attach_reading(item, level):
    item["pressure"] = {
        "version": 1,
        "container": item["container_id"],
        "started_at": item["started_at"],
        "observed_at": OBSERVED,
        "status": level,
        "resources": {},
    }


def critical_reading(item):
    attach_reading(item, "critical")
    item["pressure"].update(
        resources={
            "tasks": {
                "used": 255,
                "limit": 256,
                "limit_kind": "finite",
                "headroom": 1,
                "peak": 256,
                "denials": 3,
                "new_denials": 1,
                "level": "critical",
                "saved": 128,
                "ceiling": 512,
                "mode": "auto",
            },
            "cpu": {
                "used": 1500,
                "limit": 2000,
                "headroom": 500,
                "peak": None,
                "denials": None,
                "level": "healthy",
                "saved": 2000,
                "mode": "off",
            },
            "memory": {
                "used": 3 * GIB,
                "limit": 2 * GIB,
                "headroom": -GIB,
                "peak": 4 * GIB,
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
        action={"resource": "tasks", "outcome": "applied"},
    )


if AVAILABLE:

    class PressureBackend(DemoBackend):
        samples = log_samples = 0

        def collect(self, *, scan_storage=False):
            self.samples += 1
            report = super().collect(scan_storage=scan_storage)
            template = report["workspaces"][0]
            report["workspaces"] = []
            levels = ("healthy", "warning", "critical", "unavailable") + (None,) * 8
            for index, level in enumerate((*levels, "critical"), 1):
                item = copy.deepcopy(template)
                item.update(
                    workspace_id=workspace_id(index),
                    container_id=f"{index:064x}",
                    project=f"/synthetic/project-{index:02}",
                    started_at=STARTED,
                )
                if level == "critical":
                    critical_reading(item)
                elif level is not None:
                    attach_reading(item, level)
                if index > len(levels):
                    item["state"] = "stopped"
                report["workspaces"].append(item)
            return report

        def logs(self, workspace=None):
            self.log_samples += 1
            return super().logs(workspace)


@unittest.skipUnless(AVAILABLE, "optional dashboard dependencies unavailable")
class PressureTests(FastAsyncioTestCase):
    async def open_fleet(self, app, pilot):
        button = app.query_one("#show-fleet-pressure", Button)
        button.scroll_visible(animate=False)
        await pilot.pause()
        self.assertTrue(await pilot.click(button))
        await pilot.pause()
        self.assertIsInstance(app.screen, FleetPressure)
        return app.screen.query_one(PressureDetails)

    def assert_cell_bounded(self, widget):
        for row in widget.render().split("\n"):
            self.assertLessEqual(
                cell_len(row.plain), widget.content_size.width, row.plain
            )

    async def test_wide_and_compact_summary_and_fleet_include_all_running_workspaces(
        self,
    ):
        backend = PressureBackend()
        app = DashboardApp(backend, demo=True, read_only=True, selected=workspace_id(3))
        with patch.object(app, "_tick"):
            async with app.run_test(size=(180, 44)) as pilot:
                await app.workers.wait_for_complete()
                await pilot.pause()
                host = app.query_one("#system-report")
                table = app.query_one("#workspaces", DataTable)
                for size in ((180, 44), (80, 24)):
                    await pilot.resize_terminal(*size)
                    await pilot.pause()
                    summary = host.render().plain
                    for caption in (
                        "1 critical",
                        "1 warning",
                        "1 healthy",
                        "9 unavailable",
                    ):
                        self.assertIn(caption, summary)
                    self.assert_cell_bounded(host)
                    self.assertEqual(app.selected, workspace_id(3))
                    self.assertEqual(table.cursor_row, 2)

                monitor = next(
                    col
                    for col, value in table.columns.items()
                    if value.label.plain == "Monitor"
                )
                for index, status in (
                    (1, "Healthy"),
                    (2, "Warning"),
                    (3, "Critical"),
                    (4, "No data"),
                    (12, "No data"),
                    (13, "—"),
                ):
                    self.assertEqual(
                        table.get_cell(workspace_id(index), monitor).plain, status
                    )
                details = await self.open_fleet(app, pilot)
                content = details.render().plain
                self.assertEqual(content.count("Pressure · unavailable"), 9)
                for index in range(1, 13):
                    self.assertIn(f"project-{index:02}", content)
                self.assertNotIn("project-13", content)
                self.assert_cell_bounded(details)

                updated = copy.deepcopy(app.report)
                updated["workspaces"][2]["pressure"]["status"] = "warning"
                with patch.object(table, "clear", wraps=table.clear) as clear:
                    app._apply_report(updated, False)
                    await pilot.pause()
                    clear.assert_not_called()
                self.assertEqual(details.render().plain, content)
                self.assertEqual(
                    table.get_cell(workspace_id(3), monitor).plain, "Warning"
                )
                await pilot.press("escape")
                await pilot.pause()
                self.assertNotIsInstance(app.screen, FleetPressure)
                self.assertEqual((app.selected, table.cursor_row), (workspace_id(3), 2))
                self.assertEqual((backend.samples, backend.log_samples), (1, 1))

    async def test_selected_details_show_units_and_limits_below_existing_controls(self):
        backend = PressureBackend()
        app = DashboardApp(backend, demo=True, read_only=True, selected=workspace_id(3))
        with patch.object(app, "_tick"):
            async with app.run_test(size=(140, 60)) as pilot:
                await app.workers.wait_for_complete()
                await pilot.pause()
                inspector = app.query_one("#full-diagnostics")
                gauge_captions = r"\d+% of (?:quota|limit)"
                gauges = re.findall(gauge_captions, inspector.render().plain)
                self.assertEqual(len(gauges), 3)
                app.query_one("#workspace-pressure", Collapsible).collapsed = False
                await pilot.pause()
                details = app.query_one("#workspace-pressure-report")
                self.assertGreaterEqual(details.region.y, inspector.region.bottom)
                self.assertEqual(
                    re.findall(gauge_captions, inspector.render().plain), gauges
                )
                for resource, offset in (("cpu", 3), ("memory", 6), ("pids", 8)):
                    controls = app.query_one(f"#limit-{resource}-controls")
                    self.assertEqual(controls.region.y - inspector.region.y, offset)
                    for button in controls.query(Button):
                        self.assertTrue(button.disabled)
                rendered = details.render().plain
                for caption in (
                    "Pressure · critical",
                    "Observed 2026-01-01 00:01:00 UTC",
                    "Last action: Tasks · applied",
                    "Tasks (incl. threads) · critical",
                    "Used 255",
                    "Live limit 256",
                    "Headroom 1",
                    "Peak 256",
                    "Denials 3",
                    "New denials 1",
                    "Saved limit 128",
                    "Auto ceiling 512",
                    "Mode auto",
                    "CPU · healthy",
                    "Used 1500 mCPU",
                    "Live limit 2000 mCPU",
                    "Headroom 500 mCPU",
                    "Saved limit 2000 mCPU",
                    "Mode off",
                    "Memory · warning",
                    "Headroom -1.0 GiB",
                    "Peak 4.0 GiB",
                    "Swap · unavailable",
                    "Used 0 B",
                    "Live limit unlimited",
                    "Peak n/a",
                    "Denials n/a",
                ):
                    with self.subTest(caption=caption):
                        self.assertIn(caption, rendered)
                self.assert_cell_bounded(details)

                picker = app.query_one("#workspace-picker", Select)
                picker.value = workspace_id(13)
                await pilot.pause()
                self.assertIn(
                    "Pressure unavailable · not running", details.render().plain
                )
                picker.value = workspace_id(12)
                await pilot.pause()
                self.assertIn("Pressure · unavailable", details.render().plain)
                self.assertNotIn("Headroom", details.render().plain)
                self.assertEqual((backend.samples, backend.log_samples), (1, 1))

    def test_unknown_reports_and_action_outcomes(self):
        item = {"state": "running", "container_id": "a" * 64, "started_at": STARTED}
        critical_reading(item)
        report = item["pressure"]
        styles = dict.fromkeys(("critical", "storage", "cpu", "muted"), "")
        for field, value in (
            ("container", "b" * 64),
            ("started_at", "different"),
            ("version", 2),
            ("version", True),
            ("status", ["critical"]),
        ):
            with self.subTest(field=field, value=value):
                changed = dict(item, pressure={**report, field: value})
                self.assertEqual(pressure_status(changed), "unavailable")
                self.assertEqual(
                    _pressure_rows(changed, 80, styles)[0].plain,
                    "Pressure · unavailable",
                )
        for outcome in (
            "applied",
            "unavailable",
            "unverified",
            "ceiling",
            "cooldown",
            "reserve",
        ):
            report["action"]["outcome"] = outcome
            rows = _pressure_rows(item, 80, styles)
            self.assertIn(
                f"Last action: Tasks · {outcome}", [row.plain for row in rows]
            )
        report["action"]["outcome"] = "unknown"
        self.assertFalse(
            any("Last action" in row.plain for row in _pressure_rows(item, 80, styles))
        )
        report["resources"]["swap"]["limit_kind"] = "unknown"
        rows = _pressure_rows(item, 80, styles)
        self.assertTrue(any("Used 0 B · Live limit n/a" in row.plain for row in rows))

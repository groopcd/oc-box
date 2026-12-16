import importlib.util
import math
import unittest

try:
    from tui_test_support import FastAsyncioTestCase
except ImportError:
    from tests.tui_test_support import FastAsyncioTestCase

AVAILABLE = all(importlib.util.find_spec(name) for name in ("rich", "textual"))
if AVAILABLE:
    from rich.cells import cell_len
    from textual.app import App, ComposeResult
    from textual.widgets import Collapsible, Static

    from oc_box import tui_status as status
    from oc_box.tui import DemoBackend


@unittest.skipUnless(AVAILABLE, "optional Textual dependencies are not installed")
class StatusMeterTests(unittest.TestCase):
    def test_constant_low_history_does_not_autoscale_to_full_height(self):
        values = status.spark([22] * 60, 12)
        self.assertEqual(len(values), 12)
        self.assertNotIn("█", values)
        self.assertEqual(len(set(values)), 1)
        self.assertEqual(status.spark([0, None, 100], 3), "▁ █")
        self.assertEqual(status.spark([25], 0), "")

    def test_meters_share_numeric_and_bar_columns_and_keep_a_fixed_scale(self):
        rows = status.meters(
            [
                ("RAM", 25, "6 / 24 GiB", "blue"),
                ("CPU", 50, "50%", "green"),
                ("Home FS", 0, "0%", "yellow"),
            ],
            80,
        )
        self.assertEqual(
            [
                sum(
                    span.end - span.start
                    for span in row.spans
                    if str(span.style)
                    in ("blue on blue", "green on green", "yellow on yellow")
                )
                for row in rows
            ],
            [10, 20, 0],
        )
        for row, filled in zip(rows, (10, 20, 0)):
            self.assertEqual(row.plain[8:48], "█" * filled + "░" * (40 - filled))
            self.assertEqual(row.plain[48:50], "  ")
            self.assertLessEqual(row.cell_len, 80)

    def test_missing_readings_are_not_measured_zero(self):
        row = status.meters([("CPU", None, "n/a", "green")], 60)[0]
        self.assertIn("·", row.plain)
        self.assertNotIn("█", row.plain)
        self.assertNotIn("0%", row.plain)
        self.assertIn("n/a", row.plain)
        self.assertEqual(status.spark([math.nan, math.inf, -1, True], 4), "    ")

    def test_workspace_cpu_bar_normalizes_to_observed_quota_not_one_core(self):
        item = DemoBackend().collect()["workspaces"][0]
        item["metrics"]["cpu_percent"] = 200
        rendered = status.workspace_report(item, width=100)
        cpu = next(row for row in rendered.split("\n") if row.plain.startswith("CPU "))
        self.assertIn("200.0% / 4 CPUs", cpu.plain)
        self.assertEqual(
            sum(
                span.end - span.start
                for span in cpu.spans
                if str(span.style) == "green3 on green3"
            ),
            20,
        )

    def test_unlimited_workspace_limit_does_not_become_a_false_percentage(self):
        item = DemoBackend().collect()["workspaces"][0]
        item["effective_limits"].update(cpu_cores=0, memory_bytes=0)
        rendered = status.workspace_report(item, width=100)
        for row in rendered.split("\n"):
            if row.plain.startswith(("CPU ", "RAM ")):
                self.assertIn("unlimited", row.plain)
                self.assertNotIn("█", row.plain)
                self.assertIn("·", row.plain)

    def test_system_and_workspace_reports_are_cell_bounded_after_resize(self):
        report = DemoBackend().collect()
        item = report["workspaces"][0]
        item["project"] = "/projects/" + "中[bold]" * 40
        for width in (1, 16, 32, 48, 80, 140, 220):
            with self.subTest(width=width):
                for content in (
                    status.workspace_report(item, width=width),
                    status.system_report(
                        report["host"], [22] * 60, [38] * 60, width=width
                    ),
                    status.workspace_report(None, width=width),
                ):
                    self.assertTrue(
                        all(row.cell_len <= width for row in content.split("\n"))
                    )

    def test_zero_filesystem_capacity_is_not_described_as_unlimited_storage(self):
        content = status.system_report(
            {"filesystem": {"used_bytes": 0, "total_bytes": 0}}, width=100
        )
        self.assertNotIn("unlimited", content.plain)
        self.assertIn("n/a", content.plain)

    def test_selectable_panel_box_keeps_caption_body_and_cell_bounds(self):
        from rich.style import Style

        for width in (1, 3, 4, 16, 48, 80):
            with self.subTest(width=width):
                body = status.system_report(
                    DemoBackend().collect()["host"], width=max(1, width - 2)
                )
                boxed = status.boxed_report(
                    body, "System (OS-reported)", width, Style(color="green")
                )
                self.assertTrue(all(row.cell_len <= width for row in boxed.split("\n")))
                if width >= 48:
                    self.assertIn("System (OS-reported)", boxed.plain)
                    self.assertIn("RAM", boxed.plain)
                    self.assertIn("█", boxed.plain)
                    self.assertIn("░", boxed.plain)
                    self.assertEqual(len(boxed.split("\n")), len(body.split("\n")) + 2)

    def test_pressure_line_count_matches_pressure_rows_across_widths(self):
        started = "2026-01-01T00:00:00Z"
        running = DemoBackend().collect()["workspaces"][0]
        running["started_at"] = started
        running["pressure"] = {
            "version": 1,
            "container": running["container_id"],
            "started_at": started,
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
                "memory": {
                    "used": 2 * 1024**3,
                    "limit": 8 * 1024**3,
                    "limit_kind": "finite",
                    "headroom": 6 * 1024**3,
                    "peak": 3 * 1024**3,
                    "denials": 0,
                    "level": "warning",
                },
            },
        }
        stopped = {**running, "state": "stopped"}
        styles = dict.fromkeys(
            ("title", "muted", "cpu", "memory", "storage", "border", "critical"), ""
        )
        for item in (None, stopped, running):
            for width in (1, 16, 40, 80, 120):
                with self.subTest(state=item and item.get("state"), width=width):
                    self.assertEqual(
                        status.pressure_line_count(item, width),
                        len(status._pressure_rows(item, width, styles)),
                    )


@unittest.skipUnless(AVAILABLE, "optional Textual dependencies are not installed")
class BoxedCollapsibleTests(FastAsyncioTestCase):
    async def test_boxed_collapsible_matches_selected_workspace_borders_and_bounds(
        self,
    ):
        class BoxApp(App):
            def compose(self) -> ComposeResult:
                with status.BoxedCollapsible(
                    title="Resource pressure", collapsed=True, id="pressure"
                ):
                    yield Static("Pressure · warning\nObserved 2026-01-01")

        app = BoxApp()
        async with app.run_test(size=(60, 12)) as pilot:
            await pilot.pause()
            box = app.query_one("#pressure", Collapsible)
            title = app.query_one("#pressure CollapsibleTitle")
            self.assertIsInstance(title, status.BoxedCollapsibleTitle)
            for width in (1, 3, 4, 16, 48, 60):
                await pilot.resize_terminal(width, 12)
                await pilot.pause()
                for row in title.render().split("\n"):
                    self.assertLessEqual(cell_len(row.plain), width)
            self.assertEqual(box.region.height, 2)
            collapsed_lines = [
                strip.text for strip in app.screen._compositor.render_strips()[:2]
            ]
            self.assertTrue(collapsed_lines[0].startswith("╭─ ▶ Resource pressure "))
            self.assertTrue(collapsed_lines[0].endswith("╮"))
            self.assertTrue(
                collapsed_lines[1].startswith("╰") and collapsed_lines[1].endswith("╯")
            )

            box.collapsed = False
            await pilot.pause()
            self.assertEqual(box.region.height, 4)
            expanded_lines = [
                strip.text for strip in app.screen._compositor.render_strips()[:4]
            ]
            self.assertTrue(expanded_lines[0].startswith("╭─ ▼ Resource pressure "))
            self.assertTrue(expanded_lines[0].endswith("╮"))
            self.assertTrue(
                expanded_lines[1].startswith("│ Pressure · warning")
                and expanded_lines[1].endswith("│")
            )
            self.assertTrue(
                expanded_lines[3].startswith("╰") and expanded_lines[3].endswith("╯")
            )
            for width in (1, 3, 4, 16, 48, 60):
                await pilot.resize_terminal(width, 12)
                await pilot.pause()
                for row in title.render().split("\n"):
                    self.assertLessEqual(cell_len(row.plain), width)

    async def test_pressure_line_count_matches_mounted_pressure_details(self):
        class PressureApp(App):
            CSS = "PressureDetails { padding: 0; }"

            def compose(self) -> ComposeResult:
                yield status.PressureDetails(id="details")

        started = "2026-01-01T00:00:00Z"
        running = DemoBackend().collect()["workspaces"][0]
        running["started_at"] = started
        running["pressure"] = {
            "version": 1,
            "container": running["container_id"],
            "started_at": started,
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
                "memory": {
                    "used": 2 * 1024**3,
                    "limit": 8 * 1024**3,
                    "limit_kind": "finite",
                    "headroom": 6 * 1024**3,
                    "peak": 3 * 1024**3,
                    "denials": 0,
                    "level": "warning",
                },
            },
        }
        stopped = {**running, "state": "stopped"}
        app = PressureApp()
        async with app.run_test(size=(80, 30)) as pilot:
            widget = app.query_one("#details", status.PressureDetails)
            for width in (24, 48, 80):
                await pilot.resize_terminal(width, 30)
                await pilot.pause()
                for item in (None, stopped, running):
                    with self.subTest(state=item and item.get("state"), width=width):
                        widget.update_snapshot(item)
                        await pilot.pause()
                        self.assertEqual(
                            status.pressure_line_count(item, widget.content_size.width),
                            len(widget.render().plain.splitlines()),
                        )


if __name__ == "__main__":
    unittest.main()

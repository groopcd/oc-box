"""Textual Factory orchestrator view: every scenario at every terminal size."""

import unittest
from unittest.mock import patch

try:
    from tui_orch_support import AVAILABLE, SIZES, OrchestratorViewCase, text
    from fake_orchestrator import SCENARIOS
except ImportError:
    from tests.tui_orch_support import AVAILABLE, SIZES, OrchestratorViewCase, text
    from tests.fake_orchestrator import SCENARIOS

if AVAILABLE:
    from textual.widgets import Button

    from oc_box import tui_orch


@unittest.skipUnless(AVAILABLE, "Textual is not installed")
class OrchestratorSizeTests(OrchestratorViewCase):
    async def test_every_scenario_renders_at_every_size(self):
        for scenario in SCENARIOS:
            for size in SIZES:
                with self.subTest(scenario=scenario, size=size):
                    async with self.dashboard(scenario, size=size) as (
                        app,
                        pilot,
                        fake,
                        panel,
                    ):
                        width, height = size
                        shown = [
                            button
                            for selector in ("#orch-bar", "#orch-keys")
                            for button in panel.query_one(selector).query(
                                tui_orch._Action
                            )
                            if button.display and button.region.area
                        ]
                        self.assertTrue(shown)
                        for button in shown:
                            self.assertLessEqual(button.region.right, width)
                            self.assertLessEqual(button.region.bottom, height)
                        if scenario == "unavailable":
                            self.assertIn("Linux 6.12", text(app, "#orch-notice"))
                            continue
                        narrow = panel.has_class("-narrow")
                        self.assertEqual(narrow, width == 60)
                        self.assertTrue(app.query_one("#orch-runs").region.area)
                        if narrow:
                            await self.press(app, pilot, "enter")
                            self.assertFalse(app.query_one("#orch-runs").region.area)
                        self.assertTrue(app.query_one("#orch-main").region.area)
                        view = panel.run_view(panel._selected)
                        self.assertIsNotNone(
                            view, f"run not loaded: {panel._run_error}"
                        )
                        if view["requests"]:
                            card = app.query_one("#orch-card")
                            if width >= 80:
                                self.assertGreater(card.region.area, 0)
                        if narrow:
                            await self.press(app, pilot, "escape")
                            self.assertTrue(app.query_one("#orch-runs").region.area)

    async def test_buttons_stack_when_textual_cannot_wrap_them(self):
        # The stacked fallback applies when Textual changes what wrapping uses.
        self.assertTrue(tui_orch._CAN_WRAP)
        for wrap in (True, False):
            with (
                self.subTest(wrap=wrap),
                patch.object(tui_orch, "_CAN_WRAP", wrap),
            ):
                async with self.dashboard(size=(120, 40)) as (app, pilot, fake, panel):
                    row = app.query_one("#orch-answers")
                    buttons = [b for b in row.query(Button) if b.display]
                    self.assertGreater(len(buttons), 3)
                    rows = {button.region.y for button in buttons}
                    self.assertEqual(len(rows) == len(buttons), not wrap)
                    for index, button in enumerate(buttons):
                        for other in buttons[index + 1 :]:
                            self.assertFalse(button.region.overlaps(other.region))


if __name__ == "__main__":
    unittest.main()

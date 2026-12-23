"""Textual Factory section: what the section shows and how it fits."""

import threading
import unittest
from unittest.mock import patch

from oc_box import factory_client

try:
    from tui_factory_support import (
        AVAILABLE,
        GENERATION,
        OTHER,
        RUN,
        SESSION,
        WORKSPACE,
        FactoryDashboardCase,
        _Factory,
        _add_catalog,
        _implementation_coordinator,
    )
except ImportError:
    from tests.tui_factory_support import (
        AVAILABLE,
        GENERATION,
        OTHER,
        RUN,
        SESSION,
        WORKSPACE,
        FactoryDashboardCase,
        _Factory,
        _add_catalog,
        _implementation_coordinator,
    )

if AVAILABLE:
    from textual.widgets import Button, DataTable, Input, Select, Static, TabbedContent

    from oc_box import tui_factory


@unittest.skipUnless(AVAILABLE, "optional Textual/pyte dependencies are not installed")
class DashboardFactoryTests(FactoryDashboardCase):
    async def test_offline_factory_keeps_existing_shortcuts_and_nav(self):
        async with self.dashboard(None) as (app, pilot, root):
            await pilot.press("8")
            self.assert_factory_offline(app)
            await pilot.press("7")
            self.assertEqual(app.query_one(TabbedContent).active, "backups")
            await pilot.click("#nav-factory")
            self.assert_factory_offline(app)
            self.assertEqual(list(root.iterdir()), [])

    async def test_compact_read_only_stays_on_factory_on_switch_or_stop(self):
        api = _Factory("start_review", "cancel_run")
        async with self.dashboard(api, read_only=True, size=(80, 24)) as (
            app,
            pilot,
            root,
        ):
            section = app.query_one("#section-picker", Select)
            section.value = "factory"
            await pilot.pause()
            self.assertEqual(app.query_one(TabbedContent).active, "factory")
            self.assertFalse(app.query_one("#factory-actions").display)
            self.assertIn(
                "sample/two#low",
                str(app.query_one("#factory-workflows", Static).content),
            )
            stages = str(app.query_one("#factory-run-details", Static).content)
            self.assertIn(SESSION, stages)
            self.assertIn("Reviewing the pinned diff", stages)
            self.assertNotIn("identifier", stages)
            self.assertNotIn("private output fixture", stages)

            live_view = api.view
            api.view = None
            app.action_refresh()
            await self.settle(app, pilot)
            self.assertEqual(section.value, "factory")
            self.assert_factory_offline(app)
            api.view = live_view
            app.action_refresh()
            await self.settle(app, pilot)
            self.assertEqual(section.value, "factory")
            self.assertEqual(app.query_one("#factory-runs", DataTable).row_count, 1)

            app.query_one("#workspace-picker", Select).value = OTHER
            await self.settle(app, pilot)
            self.assertEqual(app.selected, OTHER)
            self.assertEqual(section.value, "factory")
            self.assert_factory_offline(app)

            app.query_one("#workspace-picker", Select).value = WORKSPACE
            await self.settle(app, pilot)
            self.assertEqual(app.selected, WORKSPACE)
            self.assertEqual(section.value, "factory")
            self.assertEqual(app.query_one("#factory-runs", DataTable).row_count, 1)
            app.backend.state = "stopped"
            app.action_refresh()
            await self.settle(app, pilot)
            self.assertEqual(section.value, "factory")
            self.assert_factory_offline(app)
            self.assertEqual(api.calls, [])
            self.assertEqual(list(root.iterdir()), [])

    async def test_capability_controls_dispatch_off_loop_and_refresh(self):
        api = _Factory(
            "start_review",
            "configure_review",
            "pause_queue",
            "resume_queue",
            "cancel_run",
        )
        async with self.dashboard(api) as (app, pilot, root):
            await pilot.click("#nav-factory")
            self.assertEqual(app.query_one(TabbedContent).active, "factory")
            self.assertFalse(app.query_one("#factory-reconcile_run", Button).display)
            await pilot.click("#factory-start_review")
            app.screen.query_one("#factory-base", Input).value = "main"
            app.screen.query_one("#factory-head", Input).value = "feature"
            await pilot.click("#factory-form-submit")
            await self.settle(app, pilot)
            self.assertEqual(
                api.calls[-1][:4],
                (
                    WORKSPACE,
                    "start_review",
                    {
                        "base": "main",
                        "head": "feature",
                        "source": "textual",
                        "coder": "sample/one",
                        "reviewer": "sample/two#low",
                    },
                    root,
                ),
            )
            self.assertNotEqual(api.calls[-1][4], threading.get_ident())
            self.assertEqual(api.calls[-1][5], GENERATION)
            self.assertFalse(app.query_one("#factory-start_review", Button).disabled)

            await pilot.click("#factory-configure_review")
            self.assertEqual(
                app.screen.query_one("#factory-coder", Input).value, "sample/one"
            )
            app.screen.query_one("#factory-reviewer", Input).value = "sample/three#high"
            await pilot.click("#factory-form-submit")
            await self.settle(app, pilot)
            self.assertEqual(
                api.calls[-1][1:3],
                (
                    "configure_review",
                    {"coder": "sample/one", "reviewer": "sample/three#high"},
                ),
            )

            await pilot.click("#factory-pause_queue")
            await self.settle(app, pilot)
            self.assertEqual(api.calls[-1][1:3], ("pause_queue", {}))
            self.assertFalse(app.query_one("#factory-pause_queue", Button).display)
            self.assertTrue(app.query_one("#factory-resume_queue", Button).display)
            await pilot.click("#factory-resume_queue")
            await self.settle(app, pilot)
            self.assertEqual(api.calls[-1][1:3], ("resume_queue", {}))
            await pilot.click("#factory-cancel_run")
            await self.settle(app, pilot)
            self.assertEqual(api.calls[-1][1:3], ("cancel_run", {"run_id": RUN}))
            self.assertTrue(app.query_one("#factory-cancel_run", Button).disabled)

            api.view["capabilities"].append("reconcile_run")
            run = api.view["runs"][0]
            run.update(state="uncertain", reason="outcome", cancel_requested=False)
            run["steps"][0]["state"] = "uncertain"
            app.action_refresh()
            await self.settle(app, pilot)
            await pilot.click("#factory-reconcile_run")
            await self.settle(app, pilot)
            self.assertEqual(api.calls[-1][1:3], ("reconcile_run", {"run_id": RUN}))

            count = len(api.calls)
            await pilot.click("#factory-configure_review")
            self.assertEqual(
                app.screen.query_one("#factory-coder", Input).value, "sample/one"
            )
            api.view = None
            app.query_one(tui_factory.FactoryPanel).refresh_snapshot()
            await self.settle(app, pilot)
            self.assert_factory_offline(app)
            self.assertFalse(app.screen.query("#factory-coder"))
            self.assertEqual(len(api.calls), count)

    async def test_open_review_form_keeps_the_pair_it_displays_during_model_refresh(
        self,
    ):
        api = _Factory("start_review")
        async with self.dashboard(api) as (app, pilot, _):
            await pilot.press("8")
            await pilot.click("#factory-start_review")
            displayed = app.screen.query_one("#factory-approved-models", Static)
            self.assertIn("sample/two#low", str(displayed.content))
            api.view["workflows"][0]["models"]["reviewer"] = "sample/replacement"
            app.query_one(tui_factory.FactoryPanel).refresh_snapshot()
            await self.settle(app, pilot)
            self.assertIn("sample/two#low", str(displayed.content))
            app.screen.query_one("#factory-base", Input).value = "main"
            app.screen.query_one("#factory-head", Input).value = "feature"
            with patch.object(app, "_message") as message:
                await pilot.click("#factory-form-submit")
                await self.settle(app, pilot)
                message.assert_any_call(
                    "The Factory models changed. Review the current choices before queuing again."
                )
            self.assertEqual(api.calls[-1][2]["reviewer"], "sample/two#low")

    async def test_every_action_and_findings_button_fits_inside_the_pane(self):
        # The stacked fallback applies when Textual changes what wrapping uses.
        self.assertTrue(tui_factory._CAN_WRAP)
        for size, wrap in (
            ((120, 40), True),
            ((80, 24), True),
            ((60, 20), True),
            ((80, 24), False),
        ):
            with (
                self.subTest(size=size, wrap=wrap),
                patch.object(tui_factory, "_CAN_WRAP", wrap),
            ):
                api = _implementation_coordinator()
                api.view["capabilities"].extend(
                    ("configure_review", "pause_queue", "cancel_run")
                )
                for role in ("coder", "reviewer"):
                    api.complete_step(role)
                async with self.dashboard(api, size=size) as (app, pilot, _):
                    await pilot.press("8")
                    panel = app.query_one(tui_factory.FactoryPanel)
                    # An unconfirmed start adds Verify start: the widest case.
                    panel._pending_reviews[WORKSPACE] = tui_factory._ReviewStart(
                        f"{GENERATION}.{'0' * 32}", "main", "feature", "a/b", "c/d"
                    )
                    panel._render_controls(panel._current_run())
                    await pilot.pause()
                    for row, count in (
                        ("#factory-actions", 7),
                        ("#factory-findings", 2),
                    ):
                        container = panel.query_one(row)
                        buttons = [b for b in container.query(Button) if b.display]
                        self.assertEqual(len(buttons), count)
                        rows = {button.region.y for button in buttons}
                        if not wrap:
                            self.assertEqual(len(rows), count)
                        for index, button in enumerate(buttons):
                            label = str(button.label)
                            self.assertTrue(
                                container.region.contains_region(button.region), label
                            )
                            self.assertGreater(button.region.width, len(label))
                            for other in buttons[index + 1 :]:
                                self.assertFalse(button.region.overlaps(other.region))
                            button.scroll_visible(
                                animate=False, force=True, immediate=True
                            )
                            await pilot.pause()
                            shown = app.screen.get_widget_at(
                                button.region.x + 1, button.region.y + 1
                            )[0]
                            self.assertIs(shown, button, label)

    async def test_forms_open_with_the_first_field_and_its_label_in_view(self):
        for size in ((120, 40), (80, 24), (60, 20)):
            for catalog in (False, True):
                api = _implementation_coordinator()
                api.view["capabilities"].append("configure_review")
                if catalog:
                    _add_catalog(api)
                async with self.dashboard(api, size=size) as (app, pilot, _):
                    await pilot.press("8")
                    for action in (
                        "start_review",
                        "start_implementation",
                        "configure_review",
                    ):
                        with self.subTest(size=size, catalog=catalog, action=action):
                            app.query_one(f"#factory-{action}", Button).focus()
                            await pilot.press("enter")
                            await self.settle(app, pilot)
                            await pilot.wait_for_scheduled_animations()
                            form = app.screen
                            self.assertNotEqual(form.id, "_default")
                            try:
                                field = form.query(Input).first()
                                self.assertIs(form.focused, field)
                                siblings = list(field.parent.children)
                                label = siblings[siblings.index(field) - 1]
                                shown = form.get_widget_at(
                                    label.region.x, label.region.y
                                )[0]
                                self.assertIs(shown, label)
                            finally:
                                await pilot.press("escape")
                                await self.settle(app, pilot)

    async def test_a_coordinator_left_by_an_earlier_window_is_named(self):
        why = factory_client.FactoryError("owner-gone")
        api = _Factory()
        live, api.view = api.view, None
        api.why_unavailable = lambda workspace, *, state_root: (
            why if workspace == WORKSPACE else api.FactoryError("unavailable")
        )
        async with self.dashboard(api) as (app, pilot, _):
            summary = app.query_one("#factory-summary", Static)
            self.assertEqual(str(summary.content), str(why))
            app.query_one("#workspace-picker", Select).value = OTHER
            await self.settle(app, pilot)
            self.assertIn("offline", str(summary.content))
            app.query_one("#workspace-picker", Select).value = WORKSPACE
            await self.settle(app, pilot)
            self.assertEqual(str(summary.content), str(why))
            api.view = live
            app.action_refresh()
            await self.settle(app, pilot)
            self.assertNotIn(str(why), str(summary.content))

    def test_model_requirement_messages_match_the_client_wording(self):
        self.assertEqual(
            tui_factory._ACTION_MESSAGES["owner-gone"],
            factory_client.ERRORS["owner-gone"],
        )
        for code in ("models-required", "implementation-models-required"):
            with self.subTest(code):
                self.assertEqual(
                    tui_factory._ACTION_MESSAGES[code], factory_client.ERRORS[code]
                )


if __name__ == "__main__":
    unittest.main()

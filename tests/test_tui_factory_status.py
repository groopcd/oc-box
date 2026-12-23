"""Textual Factory section: forms and views across outages and replaced coordinators."""

import asyncio
from copy import deepcopy
import threading
import unittest
from unittest.mock import patch

try:
    from tui_factory_support import (
        AVAILABLE,
        GENERATION,
        GOAL,
        IMPLEMENTATION,
        NEW_RUN,
        OTHER,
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
        GOAL,
        IMPLEMENTATION,
        NEW_RUN,
        OTHER,
        WORKSPACE,
        FactoryDashboardCase,
        _Factory,
        _add_catalog,
        _implementation_coordinator,
    )

if AVAILABLE:
    from textual.widgets import (
        Button,
        DataTable,
        Input,
        Select,
        Static,
        TabbedContent,
        TextArea,
    )

    from oc_box import tui_factory


@unittest.skipUnless(AVAILABLE, "optional Textual/pyte dependencies are not installed")
class FactoryStatusTests(FactoryDashboardCase):
    async def test_replacement_generation_retires_forms_and_fences_stale_actions(self):
        api = _Factory("configure_review", "pause_queue")
        replacement = "e" * 32
        next_replacement = "f" * 32
        async with self.dashboard(api) as (app, pilot, _):
            await pilot.press("8")
            await pilot.click("#factory-configure_review")
            self.assertEqual(
                app.screen.query_one("#factory-coder", Input).value, "sample/one"
            )

            factory = app.query_one(tui_factory.FactoryPanel)
            api.view["generation"] = replacement
            factory.refresh_snapshot()
            await self.settle(app, pilot)
            self.assertEqual(app.query_one(TabbedContent).active, "factory")
            self.assertFalse(app.screen.query("#factory-coder"))
            self.assertEqual(api.calls, [])

            # The coordinator can be replaced again after this snapshot was
            # painted. The displayed generation must be used for the request.
            api.view["generation"] = next_replacement
            await pilot.click("#factory-pause_queue")
            await self.settle(app, pilot)
            self.assertEqual(len(api.calls), 1)
            self.assertEqual(api.calls[-1][5], replacement)
            self.assertFalse(api.view["paused"])

            await pilot.click("#factory-pause_queue")
            await self.settle(app, pilot)
            self.assertEqual(len(api.calls), 2)
            self.assertEqual(api.calls[-1][5], next_replacement)
            self.assertTrue(api.view["paused"])

            api.view.pop("generation")
            factory.refresh_snapshot()
            await self.settle(app, pilot)
            self.assertFalse(app.query_one("#factory-actions").display)
            self.assertEqual(app.query_one("#factory-runs", DataTable).row_count, 1)

    async def test_inflight_read_cannot_repopulate_factory_after_workspace_switch(self):
        api = _Factory("start_review")
        loop = asyncio.get_running_loop()
        started = {key: asyncio.Event() for key in (WORKSPACE, OTHER)}
        release = {key: threading.Event() for key in (WORKSPACE, OTHER)}
        switched = asyncio.Event()
        snapshot = api.snapshot

        def delayed_snapshot(workspace, *, state_root):
            result = snapshot(workspace, state_root=state_root)
            loop.call_soon_threadsafe(started[workspace].set)
            if not release[workspace].wait(timeout=10):
                raise TimeoutError
            return result

        async with self.dashboard(api) as (app, pilot, _):
            await pilot.press("8")
            self.assertEqual(app.query_one("#factory-runs", DataTable).row_count, 1)
            panel = app.query_one(tui_factory.FactoryPanel)
            request = (panel._ready, "start_review", None)
            self.assertTrue(panel._can_dispatch(request))
            choose_workspace = app._choose_workspace

            def track_choice(target):
                choose_workspace(target)
                if app.selected == OTHER:
                    switched.set()

            with (
                patch.object(api, "snapshot", side_effect=delayed_snapshot),
                patch.object(app, "_choose_workspace", side_effect=track_choice),
            ):
                try:
                    app.query_one(tui_factory.FactoryPanel).refresh_snapshot()
                    await asyncio.wait_for(started[WORKSPACE].wait(), timeout=5)
                    picker = app.query_one("#workspace-picker", Select)
                    picker.value = OTHER
                    self.assertEqual(app.selected, WORKSPACE)
                    self.assertFalse(panel._can_dispatch(request))
                    # Interleave a status result before Changed reaches the app.
                    app._apply_report(deepcopy(app.report), False)
                    await asyncio.wait_for(switched.wait(), timeout=5)
                    self.assertEqual(picker.value, OTHER)
                    self.assert_factory_offline(app)

                    release[WORKSPACE].set()
                    await asyncio.wait_for(started[OTHER].wait(), timeout=5)
                    # The stale response has been processed, and the new
                    # workspace's own response cannot have cleared it yet.
                    self.assert_factory_offline(app)
                finally:
                    for gate in release.values():
                        gate.set()
                await self.settle(app, pilot)
            self.assert_factory_offline(app)
            self.assertEqual(api.calls, [])

    async def test_failed_status_read_keeps_start_input_until_status_returns(self):
        for catalog in (False, True):
            for action in ("start_review", "start_implementation"):
                with self.subTest(catalog=catalog, action=action):
                    api = _implementation_coordinator()
                    if catalog:
                        _add_catalog(api)
                    implementation = action == "start_implementation"
                    values = {"base": "main", "head": "feature"}
                    prefix = "#factory-"
                    if implementation:
                        prefix = "#factory-implementation-"
                        values = {
                            key: value
                            for key, value in IMPLEMENTATION.items()
                            if not catalog or key in ("base", "path", "image")
                        }
                    sent = []

                    def start(workspace, **payload):
                        sent.append(payload)
                        return {"run_id": NEW_RUN}

                    async with self.dashboard(api, size=(80, 24)) as (app, pilot, _):
                        with patch.object(
                            api,
                            "start_implementation_workflow",
                            side_effect=start,
                            create=True,
                        ):
                            await pilot.press("8")
                            panel = app.query_one(tui_factory.FactoryPanel)
                            # A click keeps focus in this pane for after dismissal.
                            await pilot.click(f"#factory-{action}")
                            await self.settle(app, pilot)
                            form = app.screen
                            for key, value in values.items():
                                form.query_one(prefix + key, Input).value = value
                            if catalog:
                                default = form.query_one(
                                    "#factory-model-default", Select
                                )
                                default.value = "local/one"
                            if implementation:
                                goal = form.query_one(TextArea)
                                goal.load_text(GOAL)
                            await pilot.pause()
                            submit = form.query_one("#factory-form-submit", Button)
                            status = form.query_one("#factory-form-status", Static)
                            self.assertFalse(submit.disabled)

                            live, api.view = api.view, None
                            panel.refresh_snapshot()
                            await self.settle(app, pilot)
                            self.assertIs(app.screen, form)
                            self.assertTrue(submit.disabled)
                            self.assertIn("status is unavailable", str(status.content))
                            submit.press()
                            await self.settle(app, pilot)
                            self.assertIs(app.screen, form)
                            self.assertEqual(api.keys, [])

                            api.view = live
                            panel.refresh_snapshot()
                            await self.settle(app, pilot)
                            self.assertIs(app.screen, form)
                            self.assertFalse(submit.disabled)
                            self.assertEqual(str(status.content), "")
                            for key, value in values.items():
                                field = form.query_one(prefix + key, Input)
                                self.assertEqual(field.value, value)
                            if implementation:
                                self.assertEqual(goal.text, GOAL)
                            submit.press()
                            await self.wait_until(pilot, lambda: api.keys)
                            await self.settle(app, pilot)
                        self.assertEqual(len(api.keys), 1)
                        if implementation:
                            self.assertEqual([item["goal"] for item in sent], [GOAL])
                        else:
                            self.assertEqual(len(api.starts), 1)

    async def test_catalog_lost_during_an_outage_loads_when_status_returns(self):
        api = _implementation_coordinator()
        _add_catalog(api)
        read = api.read_models
        reads = []

        def lost_once(box, path, data, *, expected_generation):
            reads.append(expected_generation)
            if len(reads) == 1:
                raise api.FactoryError("unavailable")
            return read(box, path, data, expected_generation=expected_generation)

        api.read_models = lost_once
        async with self.dashboard(api) as (app, pilot, _):
            await pilot.press("8")
            panel = app.query_one(tui_factory.FactoryPanel)
            await pilot.click("#factory-start_review")
            await self.settle(app, pilot)
            form = app.screen
            live, api.view = api.view, None
            panel.refresh_snapshot()
            await self.settle(app, pilot)
            api.view = live
            panel.refresh_snapshot()
            await self.settle(app, pilot)
            self.assertIs(app.screen, form)
            self.assertEqual(reads, [GENERATION, GENERATION])
            default = form.query_one("#factory-model-default", Select)
            self.assertFalse(default.disabled)

    async def test_changed_workspace_or_coordinator_closes_a_start_form_with_notice(
        self,
    ):
        def replaced(app, api):
            api.view["generation"] = "e" * 32
            app.query_one(tui_factory.FactoryPanel).refresh_snapshot()

        def restarted(app, api):
            app.backend.started_at = "2026-12-22T00:00:00Z"
            app.action_refresh()

        def stopped(app, api):
            app.backend.state = "stopped"
            app.action_refresh()

        for name, change, outage in (
            ("coordinator replaced", replaced, False),
            ("coordinator replaced during an outage", replaced, True),
            ("workspace restarted", restarted, False),
            ("workspace stopped", stopped, False),
        ):
            with self.subTest(name):
                api = _implementation_coordinator()
                async with self.dashboard(api) as (app, pilot, _):
                    await pilot.press("8")
                    goal = await self.open_implementation(app, pilot)
                    goal.load_text(GOAL)
                    form = app.screen
                    if outage:
                        live, api.view = api.view, None
                        app.query_one(tui_factory.FactoryPanel).refresh_snapshot()
                        await self.settle(app, pilot)
                        api.view = live
                    with patch.object(app, "notify") as notify:
                        change(app, api)
                        await self.settle(app, pilot)
                    self.assertIsNot(app.screen, form)
                    self.assertEqual(goal.text, "")
                    notify.assert_called_once()
                    self.assertIn("Nothing was sent", notify.call_args.args[0])
                    self.assertEqual(api.keys, [])

    async def test_unreadable_workspace_report_keeps_a_start_form(self):
        api = _implementation_coordinator()
        async with self.dashboard(api) as (app, pilot, _):
            await pilot.press("8")
            goal = await self.open_implementation(app, pilot)
            goal.load_text(GOAL)
            form = app.screen
            submit = form.query_one("#factory-form-submit", Button)

            async def report(state):
                app.backend.state = state
                app.action_refresh()
                await self.settle(app, pilot)

            await report("unavailable")
            self.assertIs(app.screen, form)
            self.assertTrue(submit.disabled)
            await report("running")
            self.assertIs(app.screen, form)
            self.assertFalse(submit.disabled)
            self.assertEqual(goal.text, GOAL)
            await report("unavailable")
            await report("stopped")
            self.assertIsNot(app.screen, form)
            self.assertEqual(goal.text, "")

    async def test_waiting_form_reads_status_again_with_auto_refresh_off(self):
        api = _implementation_coordinator()
        async with self.dashboard(api) as (app, pilot, _):
            app._monitoring_settings.update(auto_refresh=False, interval=0.05)
            await pilot.press("8")
            await self.open_implementation(app, pilot)
            submit = app.screen.query_one("#factory-form-submit", Button)
            live, api.view = api.view, None
            app.query_one(tui_factory.FactoryPanel).refresh_snapshot()
            await self.settle(app, pilot)
            self.assertTrue(submit.disabled)
            api.view = live
            await self.wait_until(pilot, lambda: not submit.disabled)
            self.assertFalse(submit.disabled)


if __name__ == "__main__":
    unittest.main()

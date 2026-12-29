"""Headless Status review and dispatch over synthetic pressure reports."""

import asyncio
from contextlib import asynccontextmanager
from copy import deepcopy
import importlib.util
import threading
import unittest

try:
    from tui_test_support import FastAsyncioTestCase
except ImportError:
    from tests.tui_test_support import FastAsyncioTestCase
from unittest.mock import patch

AVAILABLE = all(importlib.util.find_spec(name) for name in ("textual", "pyte"))
if AVAILABLE:
    from textual.widgets import Button, Collapsible, Input, Select, Static

    from oc_box import resource_fix
    from oc_box.tui import PressureDemoBackend
    from oc_box.tui_app import DashboardApp
    from oc_box.tui_fix_dialog import FixReviewDialog


CRITICAL, WARNING, HEALTHY, UNAVAILABLE, STOPPED = (
    f"{index:032x}" for index in range(1, 6)
)
GIB = 1024**3


if AVAILABLE:

    class FixBackend(PressureDemoBackend):
        def __init__(self):
            self.report = super().collect()
            self.calls, self.manual_calls = [], []
            self.collect_count, self.log_count = 0, 0
            self.entered, self.release = threading.Event(), threading.Event()
            self.failure = None

        def collect(self, *, scan_storage=False):
            self.collect_count += 1
            return deepcopy(self.report)

        def logs(self, workspace=None):
            self.log_count += 1
            return super().logs(workspace)

        def _wait(self):
            self.entered.set()
            if not self.release.wait(60):
                raise TimeoutError("synthetic Apply gate timed out")

        def apply_fix(self, review, proposal, *, read_only, demo):
            self.calls.append((review, proposal, read_only, demo))
            self._wait()
            if self.failure:
                raise self.failure
            workspace = next(
                item
                for item in self.report["workspaces"]
                if item["workspace_id"] == review.workspace_id
            )
            key = {"tasks": "pids", "memory": "memory_bytes"}[proposal.resource]
            workspace["effective_limits"][key] = proposal.target
            if proposal.kind == "permanent":
                workspace["configured_limits"][key] = proposal.target

        def apply_live_limits(self, draft, *, read_only, demo):
            self.manual_calls.append(draft)
            self._wait()


@unittest.skipUnless(AVAILABLE, "optional dashboard dependencies unavailable")
class PressureFixTests(FastAsyncioTestCase):
    async def settle(self, app, pilot):
        await asyncio.wait_for(app.workers.wait_for_complete(), timeout=60)
        await pilot.pause()

    @asynccontextmanager
    async def dashboard(self, backend, *, selected=CRITICAL, **mode):
        app = DashboardApp(backend, selected=selected, **mode)
        with patch.object(app, "_tick"):
            async with app.run_test(size=(140, 42)) as pilot:
                try:
                    await self.settle(app, pilot)
                    yield app, pilot
                finally:
                    backend.release.set()

    async def open_fix(self, app, pilot):
        button = app.query_one("#fix-pressure", Button)
        self.assertTrue(button.display)
        self.assertFalse(button.disabled)

        # Expansion relayout and Collapsible's automatic scroll are deferred;
        # wait for real compositor geometry inside the visible screen before
        # clicking so pilot.click never races an animated scroll.
        async def reveal_fix():
            while True:
                await pilot.pause(0.01)
                if button.region:
                    geometry = app.screen.find_widget(button)
                    if (
                        geometry.region.intersection(geometry.clip) == geometry.region
                        and geometry.region.y >= 0
                        and geometry.region.bottom <= app.screen.size.height
                    ):
                        return
                    button.scroll_visible(animate=False)

        try:
            await asyncio.wait_for(reveal_fix(), timeout=3)
        except asyncio.TimeoutError:
            self.fail("The Fix action remained clipped or off-screen after expansion.")
        self.assertTrue(await pilot.click(button))
        await pilot.pause()
        self.assertIsInstance(app.screen, FixReviewDialog)
        return app.screen

    async def choose(self, dialog, pilot, index):
        apply = dialog.query_one("#fix-apply", Button)
        self.assertTrue(apply.disabled)
        dialog.query_one("#fix-choice", Select).value = index
        await pilot.pause()
        self.assertFalse(apply.disabled)
        return apply

    def review_text(self, screen):
        return "\n".join(widget.render().plain for widget in screen.query(Static))

    def command_text(self, dialog):
        return dialog.query_one("#fix-command", Static).render().plain

    async def test_demo_preview_is_reachable_and_keeps_stopped_and_running_reasons(
        self,
    ):
        backend = FixBackend()
        async with self.dashboard(backend, demo=True) as (app, pilot):
            await pilot.resize_terminal(118, 38)
            await pilot.pause()
            fix = app.query_one("#fix-pressure", Button)
            apply = app.query_one("#apply-live-limits", Button)
            self.assertEqual(list(fix.parent.children)[-2:], [apply, fix])
            self.assertEqual(apply.region.y, fix.region.y)
            self.assertLessEqual(fix.region.right, fix.parent.content_region.right)
            await pilot.resize_terminal(80, 24)
            app.query_one("#workspace-inspector", Collapsible).collapsed = False
            dialog = await self.open_fix(app, pilot)
            for expected in (
                "api-gateway",
                "Demo preview: Apply is disabled.",
                "Live · Tasks: 4096 tasks → 4608 tasks",
                "The saved workspace setting is unchanged.",
                "Permanent · Tasks",
                "Stop the workspace normally",
            ):
                self.assertIn(expected, self.review_text(dialog))
            apply = dialog.query_one("#fix-apply", Button)
            self.assertTrue(apply.disabled)
            self.assertEqual(apply.styles.border.top[0], "round")
            await pilot.press("escape")
            self.assertNotIsInstance(app.screen, FixReviewDialog)

            picker = app.query_one("#workspace-picker", Select)
            for target in (HEALTHY, UNAVAILABLE):
                picker.value = target
                await pilot.pause()
                self.assertTrue(fix.display)
                self.assertTrue(fix.disabled)
                self.assertEqual(fix.label.plain, "Fix")
                self.assertEqual(fix.styles.border.top[0], "round")
            picker.value = STOPPED
            await pilot.pause()
            dialog = await self.open_fix(app, pilot)
            for expected in (
                "archived-job",
                "Stopped · last recorded pressure",
                "Live · Memory: 8.0 GiB → 9.0 GiB · unavailable",
                "The workspace is stopped.",
                "Permanent · Memory: 8.0 GiB → 9.0 GiB",
                "Its OS and private home are retained.",
            ):
                self.assertIn(expected, self.review_text(dialog))
            choice = dialog.query_one("#fix-choice", Select)
            choice.value = 1
            await pilot.pause()
            self.assertIn(
                f"oc-box reset --workspace {STOPPED} --memory 9g",
                self.command_text(dialog),
            )
            self.assertNotIn("after stopping", self.command_text(dialog))
            apply = dialog.query_one("#fix-apply", Button)
            field = dialog.query_one("#fix-value", Input)
            self.assertEqual(field.value, "9g")
            field.value = "10g"
            await pilot.pause()
            self.assertIn("--memory 10g", self.command_text(dialog))
            self.assertTrue(apply.disabled)
            self.assertTrue(await pilot.click(dialog.query_one("#fix-cancel")))

            picker.value = CRITICAL
            await pilot.pause()
            dialog = await self.open_fix(app, pilot)
            apply = dialog.query_one("#fix-apply", Button)
            choice = dialog.query_one("#fix-choice", Select)
            choice.value = 0
            await pilot.pause()
            field = dialog.query_one("#fix-value", Input)
            self.assertEqual(field.value, "4608")
            self.assertIn(
                f"podman --remote=false update --pids-limit=4608 -- {dialog.review.container_id}",
                self.command_text(dialog),
            )
            field.value = "5120"
            await pilot.pause()
            self.assertIn("--pids-limit=5120", self.command_text(dialog))
            command = dialog.find_widget(dialog.query_one("#fix-command"))
            self.assertEqual(command.region.intersection(command.clip), command.region)
            self.assertTrue(apply.disabled)

            choice.value = 1
            await pilot.pause()
            self.assertEqual(field.value, "4608")
            self.assertIn("after stopping", self.command_text(dialog))
            self.assertIn(
                f"oc-box reset --workspace {CRITICAL} --pids-limit 4608",
                self.command_text(dialog),
            )
            self.assertTrue(apply.disabled)
            with patch.object(app, "_write_clipboard") as write:
                await pilot.press("ctrl+shift+y")
                write.assert_not_called()
            await pilot.press("escape")
            self.assertEqual(
                (backend.calls, backend.collect_count, backend.log_count), ([], 1, 1)
            )

    async def test_read_only_and_unsupported_reviews_are_visible_without_apply(self):
        for read_only in (True, False):
            with self.subTest(read_only=read_only):
                backend = FixBackend()
                if not read_only:
                    warning = backend.report["workspaces"][1]["pressure"]
                    warning["resources"]["memory"]["increase_room"] = 0
                async with self.dashboard(
                    backend, selected=WARNING, read_only=read_only
                ) as (app, pilot):
                    dialog = await self.open_fix(app, pilot)
                    apply = dialog.query_one("#fix-apply", Button)
                    dialog.query_one("#fix-choice", Select).value = 0
                    await pilot.pause()
                    self.assertTrue(apply.disabled)
                    self.assertIn(
                        "Read-only preview"
                        if read_only
                        else "increase exceeds verified host or parent cgroup headroom",
                        self.review_text(dialog),
                    )
                    if read_only:
                        field = dialog.query_one("#fix-value", Input)
                        field.value = "10g"
                        await pilot.pause()
                        self.assertIn(
                            f"podman --remote=false update --memory={10 * GIB} "
                            f"--memory-swap={12 * GIB} -- {dialog.review.container_id}",
                            self.command_text(dialog),
                        )
                        self.assertTrue(apply.disabled)
                    await pilot.press("escape")
                    self.assertEqual(backend.calls, [])

    async def test_live_apply_dispatches_once_and_refreshes_verified_status(self):
        backend = FixBackend()
        async with self.dashboard(backend) as (app, pilot):
            dialog = await self.open_fix(app, pilot)
            base = dialog.review.proposals[0]
            proposal = resource_fix.edit(dialog.review, base, "5000")
            self.assertTrue(resource_fix.valid_choice(dialog.review, proposal))
            apply = await self.choose(dialog, pilot, 0)
            field = dialog.query_one("#fix-value", Input)
            for invalid in ("4096", "5121", "5000 extra"):
                field.value = invalid
                await pilot.pause()
                self.assertTrue(apply.disabled)
                self.assertEqual(self.command_text(dialog), "")
                self.assertIn("Enter a valid increase", self.review_text(dialog))
            field.value = "5000"
            await pilot.pause()
            self.assertFalse(apply.disabled)
            self.assertIn("--pids-limit=5000", self.command_text(dialog))
            self.assertTrue(await pilot.click(dialog.query_one("#fix-cancel")))
            self.assertEqual(backend.calls, [])

            dialog = await self.open_fix(app, pilot)
            apply = await self.choose(dialog, pilot, 0)
            field = dialog.query_one("#fix-value", Input)
            self.assertEqual(field.value, "4608")
            field.value = "5000"
            await pilot.pause()
            self.assertIn("4096 tasks → 5000 tasks", self.review_text(dialog))
            self.assertIn("--pids-limit=5000", self.command_text(dialog))
            apply.press()
            apply.press()
            await pilot.pause()
            self.assertTrue(await asyncio.to_thread(backend.entered.wait, 60))
            self.assertEqual(backend.calls, [(dialog.review, proposal, False, False)])
            self.assertTrue(app.query_one("#fix-pressure", Button).disabled)
            self.assertTrue(app.query_one("#limit-cpu-more", Button).disabled)
            app._stage_limit("cpu", 1)
            app._apply_limits()
            self.assertEqual(backend.manual_calls, [])
            self.assertNotIn(
                "limit updated and verified", app.query_one("#notice").render().plain
            )

            # A poll can see a mutation before the worker has verified its result.
            early = deepcopy(backend.report)
            early["workspaces"][0]["effective_limits"]["pids"] = 5000
            app._apply_report(early, False, app._limit_revision)
            self.assertEqual(app._workspace()["effective_limits"]["pids"], 4096)

            backend.release.set()
            await self.settle(app, pilot)
            self.assertEqual(app._workspace()["effective_limits"]["pids"], 5000)
            self.assertEqual(app._workspace()["configured_limits"]["pids"], 2048)
            self.assertEqual(len(backend.calls), 1)
            self.assertIn(
                "Live Tasks limit updated and verified",
                app.query_one("#notice").render().plain,
            )
            self.assertEqual((backend.collect_count, backend.log_count), (2, 1))

    async def test_stopped_permanent_apply_only_dispatches_after_selection(self):
        backend = FixBackend()
        backend.release.set()
        async with self.dashboard(backend, selected=STOPPED) as (app, pilot):
            dialog = await self.open_fix(app, pilot)
            self.assertEqual(backend.calls, [])
            apply = dialog.query_one("#fix-apply", Button)
            self.assertTrue(apply.disabled)
            choice = dialog.query_one("#fix-choice", Select)
            choice.focus()
            await pilot.press("enter", "down", "down", "enter")
            self.assertEqual(choice.value, 1)
            self.assertFalse(apply.disabled)
            self.assertTrue(await pilot.click(apply))
            await self.settle(app, pilot)
            self.assertEqual(
                backend.calls,
                [(dialog.review, dialog.review.proposals[1], False, False)],
            )
            self.assertEqual(app._workspace()["state"], "stopped")
            self.assertEqual(
                app._workspace()["configured_limits"]["memory_bytes"], 9 * GIB
            )
            self.assertIn(
                "Permanent Memory limit applied, saved, and verified",
                app.query_one("#notice").render().plain,
            )

    async def test_changed_selection_or_mode_does_not_dispatch(self):
        backend = FixBackend()
        async with self.dashboard(backend) as (app, pilot):
            dialog = await self.open_fix(app, pilot)
            apply = await self.choose(dialog, pilot, 0)
            app._choose_workspace(WARNING)
            app._choose_workspace(CRITICAL)
            self.assertTrue(await pilot.click(apply))
            await pilot.pause()
            self.assertIn("no longer current", app.query_one("#notice").render().plain)

            dialog = await self.open_fix(app, pilot)
            apply = await self.choose(dialog, pilot, 0)
            report = deepcopy(app.report)
            report["workspaces"][0]["pressure"]["resources"]["tasks"][
                "increase_room"
            ] = 0
            app._apply_report(report, False)
            self.assertTrue(await pilot.click(apply))
            await pilot.pause()
            self.assertIn("no longer current", app.query_one("#notice").render().plain)
            app._apply_report(deepcopy(backend.report), False)

            dialog = await self.open_fix(app, pilot)
            apply = await self.choose(dialog, pilot, 0)
            app.read_only = True
            self.assertTrue(await pilot.click(apply))
            await pilot.pause()
            self.assertIn("Read-only preview", app.query_one("#notice").render().plain)
            self.assertEqual(backend.calls, [])

    async def test_existing_cpu_ram_apply_blocks_fix_dispatch(self):
        backend = FixBackend()
        async with self.dashboard(backend) as (app, pilot):
            app._stage_limit("cpu", 1)
            app._apply_limits()
            self.assertTrue(await asyncio.to_thread(backend.entered.wait, 60))
            dialog = await self.open_fix(app, pilot)
            self.assertTrue(dialog.query_one("#fix-apply", Button).disabled)
            self.assertIn("Wait for the current operation", self.review_text(dialog))
            await pilot.press("escape")
            backend.release.set()
            await self.settle(app, pilot)
            self.assertEqual(len(backend.manual_calls), 1)
            self.assertEqual(backend.calls, [])

    async def test_failure_and_uncertainty_are_distinct_safe_notices(self):
        backend = FixBackend()
        backend.release.set()
        async with self.dashboard(backend) as (app, pilot):
            for failure, expected in (
                (resource_fix.FixError("reserve"), "Pressure fix not applied"),
                (RuntimeError("PRIVATE_ENGINE_ERROR"), "Pressure fix unverified"),
            ):
                backend.failure = failure
                dialog = await self.open_fix(app, pilot)
                apply = await self.choose(dialog, pilot, 0)
                self.assertTrue(await pilot.click(apply))
                await self.settle(app, pilot)
                notice = app.query_one("#notice").render().plain
                self.assertIn(expected, notice)
                self.assertNotIn("PRIVATE_ENGINE_ERROR", notice)
                self.assertEqual(app._workspace()["effective_limits"]["pids"], 4096)
            self.assertEqual(
                (len(backend.calls), backend.collect_count, backend.log_count),
                (2, 3, 1),
            )

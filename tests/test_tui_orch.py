"""Textual Factory orchestrator view: what the view shows and how it is moved around."""

import unittest
from unittest.mock import patch

from oc_box import factory_orch_protocol as protocol

try:
    from tui_orch_support import AVAILABLE, WORKSPACE, OrchestratorViewCase, text
    import tui_factory_support as fixtures
    from fake_orchestrator import FakeOrchestrator
except ImportError:
    from tests.tui_orch_support import AVAILABLE, WORKSPACE, OrchestratorViewCase, text
    from tests import tui_factory_support as fixtures
    from tests.fake_orchestrator import FakeOrchestrator

if AVAILABLE:
    from textual.geometry import Region
    from textual.widgets import (
        Button,
        DataTable,
        OptionList,
        Select,
        Static,
        TextArea,
    )

    from oc_box import tui_orch


@unittest.skipUnless(AVAILABLE, "Textual is not installed")
class RequestWordingTests(unittest.TestCase):
    def test_a_package_request_shows_its_names_reason_and_effect(self):
        request = {
            "kind": "package",
            "action": "system",
            "resources": ["tree", "jq"],
            "patterns": [],
            "message": "To list the files",
            "held": True,
            "host": "",
        }
        agent = {"name": "Tests", "role": "builder"}
        content = str(tui_orch.question_content(request, agent))
        self.assertIn("Tests agent asks for system packages:", content)
        self.assertIn("tree\n", content)
        self.assertIn("jq\n", content)
        self.assertIn("Reason: To list the files", content)
        self.assertIn(protocol.REQUEST_WARNINGS["system"], content)
        self.assertNotIn("For this run", content)

    def test_a_plan_shows_what_the_planner_replaced_or_tried_to_drop(self):
        checks = [
            {"name": "A", "argv": ["true"], "replaced": ["make", "asked"]},
            {"name": "B", "argv": ["false"], "restored": True},
        ]
        run = {
            "plan": {
                "revision": 1,
                "summary": "",
                "tasks": [],
                "checks": checks,
                "prepare": [],
            },
            "max_agents": 3,
            "permissions": "ask",
            "models": {role: "a/b" for role in protocol.ROLES},
        }
        content = str(tui_orch.plan_content(run))
        self.assertIn(f"{protocol.CHECK_REPLACED_TEXT}: make asked", content)
        self.assertIn(protocol.CHECK_RESTORED_TEXT, content)
        self.assertNotIn(protocol.SERVERS_TITLE, content)  # an older coordinator

        run["plan"]["setup"] = {
            "servers": [
                {
                    "name": "docs",
                    "type": "remote",
                    "program": "",
                    "variables": [],
                    "project": False,
                },
                {
                    "name": "search",
                    "type": "local",
                    "program": "npx",
                    "variables": [],
                    "project": False,
                },
            ],
            "left_out": ["MCP server files: it has no command"],
            "more": 2,
        }
        content = str(tui_orch.plan_content(run))
        for title, items, note in protocol.setup_sections(run["plan"]["setup"]):
            for line in (title, *items, note):
                self.assertIn(line, content)
        self.assertIn("search: runs npx with no environment variables", content)


@unittest.skipUnless(AVAILABLE, "Textual is not installed")
class OrchestratorViewTests(OrchestratorViewCase):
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

    async def test_key_hints_work_with_the_mouse(self):
        async with self.dashboard(size=(120, 40)) as (app, pilot, fake, panel):
            for selector in ("#orch-do-answer-deny", "#orch-do-pause"):
                self.assertTrue(await pilot.click(selector))
                await self.settle(app, pilot)
            self.assertEqual(
                [action for action, _ in fake.calls], ["orch_answer", "orch_pause"]
            )
            self.assertEqual(fake.calls[0][1]["answer"], "deny")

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

    async def test_a_hidden_request_refusal_is_explained(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            fake.fail_next("request-hidden", "orch_answer")
            await self.press(app, pilot, "Y")
            self.assertIn("nothing was allowed", text(app, "#notice"))
            self.assertTrue(app.query_one("#orch-card").display)


if __name__ == "__main__":
    unittest.main()

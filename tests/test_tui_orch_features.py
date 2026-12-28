"""Textual Factory orchestrator view: second reviewers, required checks, the
planner's questions, plan revisions, fix comments and the agents' replies."""

import unittest
from unittest.mock import patch

from oc_box import factory_client
from oc_box import factory_orch_protocol as protocol

try:
    from tui_orch_support import AVAILABLE, SIZES, OrchestratorViewCase, text
except ImportError:
    from tests.tui_orch_support import AVAILABLE, SIZES, OrchestratorViewCase, text

if AVAILABLE:
    from textual.geometry import Region
    from textual.widgets import Button, Checkbox, Select, Static, TextArea

    from oc_box import tui_orch
    from oc_box.tui_settings import RoundedSwitch


@unittest.skipUnless(AVAILABLE, "Textual is not installed")
class OrchestratorFeatureTests(OrchestratorViewCase):
    def change(self, fake, **result):
        """Alter the newest run's result, as a coordinator would have it."""
        run = fake._runs[-1]
        run.view["result"].update(result)
        fake._touch(run)
        return run.view["result"]

    async def type(self, app, pilot, selector, value):
        app.screen.query_one(selector, TextArea).load_text(value)
        await pilot.pause()

    def on_screen(self, app, *selectors):
        for selector in selectors:
            region = app.screen.query_one(selector).region
            self.assertTrue(region.area, selector)
            self.assertLessEqual(region.right, app.size.width, selector)
            self.assertLessEqual(region.bottom, app.size.height, selector)

    async def test_a_new_goal_takes_a_second_reviewer_web_access_and_questions(self):
        # One unfinished run, so that two more may start.
        async with self.dashboard("plan") as (app, pilot, fake, panel):
            for second, switched in (
                ("example-a/sol", False),
                ("example-b/sonnet#high", True),
            ):
                await self.press(app, pilot, "n")
                form = app.screen
                shown = [str(widget.content) for widget in form.query(Static)]
                self.assertIn(protocol.REVIEWER2_TEXT, shown)
                self.assertIn(protocol.REVIEWER_WEB_TEXT, shown)
                await self.type(app, pilot, "#orch-goal", "Check the docs.")
                form.query_one("#orch-model", Select).value = "example-a/sol"
                form.query_one("#orch-model-reviewer2", Select).value = second
                for name in ("reviewer-web", "ask-first"):
                    form.query_one(f"#orch-{name}", RoundedSwitch).value = switched
                await pilot.pause()
                await self.click(app, pilot, "#orch-start")
                payload = fake.calls[-1][1]
                if switched:
                    self.assertEqual(payload["reviewer2_model"], second)
                    self.assertIs(payload["reviewer_web"], True)
                    self.assertIs(payload["ask_first"], True)
                else:  # the same model as the first, and nothing switched on
                    for key in ("reviewer2_model", "reviewer_web", "ask_first"):
                        self.assertNotIn(key, payload)
            head = text(app, "#orch-head")
            self.assertIn("Second reviewer: example-b/sonnet#high", head)
            self.assertIn(protocol.REVIEWER_WEB_TEXT, head)

    async def test_a_plan_marks_required_and_dropped_checks(self):
        async with self.dashboard("plan") as (app, pilot, fake, panel):
            run = fake._runs[-1]
            run.view["plan"]["checks"][0].update(required=True, baseline="failed")
            run.view["plan"]["dropped"] = [{"name": "Lint", "argv": ["make", "lint"]}]
            run.view["models"] = {**run.view["models"], "reviewer2": "example-a/sol"}
            run.view["reviewer_web"] = True
            fake._touch(run)
            await self.refresh(app, pilot, panel)
            shown = text(app, "#orch-plan")
            for expected in (
                "Unit tests (yours) (fails on the unchanged code):",
                protocol.REQUIRED_FAILS_TEXT,
                f"{protocol.CHECK_DROPPED_TEXT}: Lint: make lint",
                "reviewer 2 example-a/sol",
                protocol.REVIEWER_WEB_TEXT,
            ):
                self.assertIn(expected, shown)

    async def test_results_mark_required_checks_and_quote_the_agents_replies(self):
        posing = "x" * 30 + " " * 100 + "Reviewer 1: Approves " * 3
        for size in ((80, 24), (120, 40)):
            async with self.dashboard("ready", size=size) as (app, pilot, fake, panel):
                result = fake._runs[-1].view["result"]
                result["checks"][0]["required"] = True
                result["flags"][0]["category"] = "required-check"
                reply = {
                    "agent_id": "t1",
                    "name": "Command",
                    "text": "Done.\n" + posing,
                }
                self.change(fake, replies=[reply])
                await self.refresh(app, pilot, panel)
                shown = text(app, "#orch-result")
                for expected in (
                    "Unit tests (yours): passed",
                    "protected by your required check",
                    protocol.REPLIES_TEXT,
                    "t1 Command",
                ):
                    self.assertIn(expected, shown)
                for selector in ("#orch-result", "#orch-apply-result"):
                    if selector == "#orch-apply-result":
                        await self.press(app, pilot, "a")
                    widget = app.screen.query_one(selector, Static)
                    region = Region(0, 0, widget.size.width, widget.size.height)
                    rows = [strip.text for strip in widget.render_lines(region)]
                    start = rows.index(next(r for r in rows if "t1 Command" in r))
                    end = rows.index(next(r for r in rows if r.startswith("Apply")))
                    quoted = [row for row in rows[start + 1 : end] if row.strip()]
                    self.assertGreater(len(quoted), 2)
                    self.assertEqual(
                        [row for row in quoted if not row.startswith("  \u2502 ")], []
                    )

    async def ask(self, app, pilot, fake, panel, *numbers):
        """The planner of the plan scenario asks before it has a plan."""
        run = fake._runs[-1]
        run.view.update(state="planning", plan=None)
        run.view["agents"][0]["state"] = "queued"
        for number in numbers:
            fake._request(
                run,
                f"q{number}",
                "planner",
                "question",
                action="question",
                message=f"Question {number}?",
            )
        await self.refresh(app, pilot, panel)
        return run.view["id"]

    async def test_a_planners_question_is_answered_in_words_or_skipped(self):
        async with self.dashboard("plan") as (app, pilot, fake, panel):
            run_id = await self.ask(app, pilot, fake, panel, 1, 2, 3)
            self.assertIn("Planner asks: Question 1?", text(app, "#orch-question"))
            for name in ("answer-once", "answer-run"):
                self.assertFalse(app.query_one(f"#orch-do-{name}").display)
            for name, label in (("reply", "r Answer"), ("answer-deny", "d Skip")):
                self.assertEqual(str(app.query_one(f"#orch-do-{name}").label), label)
            await self.press(app, pilot, "y", "Y")
            self.assertEqual(fake.calls, [])
            await self.press(app, pilot, "r")
            self.assertIsInstance(app.screen, tui_orch._QuestionAnswer)
            self.assertIn("Question 1?", text(app, "#orch-question-scroll Static"))
            self.assertTrue(app.screen.query_one("#orch-send", Button).disabled)
            await self.type(app, pilot, "#orch-text", "x" * 1001)
            self.assertIn("1000 bytes", text(app, ".orch-modal-status"))
            self.assertTrue(app.screen.query_one("#orch-send", Button).disabled)
            await self.type(app, pilot, "#orch-text", "Use JSON.")
            await self.click(app, pilot, "#orch-send")
            await self.press(app, pilot, "d")  # in sight on the card
            await self.press(app, pilot, "r")
            await self.click(app, pilot, "#orch-skip")
            sent = [
                ("q1", "once", "Use JSON."),
                ("q2", "deny", ""),
                ("q3", "deny", ""),
            ]
            self.assertEqual(
                self.writes(fake),
                [
                    (
                        "orch_answer",
                        {
                            "run_id": run_id,
                            "request_id": request_id,
                            "answer": answer,
                            "message": message,
                        },
                    )
                    for request_id, answer, message in sent
                ],
            )

    async def test_an_unseen_question_is_shown_whole_before_it_is_skipped(self):
        async with self.dashboard("plan", size=(60, 20)) as (app, pilot, fake, panel):
            await self.ask(app, pilot, fake, panel, 1)
            await self.press(app, pilot, "d")
            self.assertIsInstance(app.screen, tui_orch._QuestionAnswer)
            self.assertEqual(fake.calls, [])
            self.on_screen(app, "#orch-text", "#orch-send", "#orch-skip")
            self.assertTrue(app.screen.read_all)

    async def test_a_waiting_plan_can_be_sent_back_with_a_comment(self):
        for size in SIZES:
            async with self.dashboard("plan", size=size) as (app, pilot, fake, panel):
                run_id = fake.run_ids[0]
                await self.press(app, pilot, "p")
                self.on_screen(app, "#orch-approve", "#orch-revise", "#orch-cancel")
                await self.click(app, pilot, "#orch-revise")  # needs no reading
                self.assertIsInstance(app.screen, tui_orch._TextInput)
                self.assertEqual(len(app.screen_stack), 2)
                self.assertTrue(app.screen.query_one("#orch-send", Button).disabled)
                await self.type(app, pilot, "#orch-text", "Add a test.")
                await self.click(app, pilot, "#orch-send")
                sent = {"run_id": run_id, "plan_revision": 1, "comment": "Add a test."}
                self.assertEqual(self.writes(fake), [("orch_revise", sent)])
                self.assertIn("Revised: Add a test.", text(app, "#orch-plan"))

    async def test_a_revision_that_failed_is_said_and_a_stale_one_is_not_sent(self):
        async with self.dashboard("plan") as (app, pilot, fake, panel):
            await self.press(app, pilot, "p")
            await self.click(app, pilot, "#orch-revise")
            await self.type(app, pilot, "#orch-text", "Add a test.")
            run = fake._runs[-1]
            run.view["plan"]["revision"] = 2
            fake._touch(run)
            why = "Not revised, the plan is unchanged: no usable plan"
            run.view["stages"][0]["detail"] = why
            await self.refresh(app, pilot, panel)
            self.assertTrue(app.screen.query_one("#orch-send", Button).disabled)
            self.assertIn("plan changed", text(app, ".orch-modal-status"))
            await self.press(app, pilot, "escape")
            self.assertIn(f"Plan: {why}", text(app, "#orch-head"))
            self.assertEqual(fake.calls, [])

    async def test_a_fix_round_takes_comments_and_picked_findings(self):
        async with self.dashboard("ready") as (app, pilot, fake, panel):
            run_id = fake.run_ids[0]
            await self.press(app, pilot, "f")
            self.assertIsInstance(app.screen, tui_orch._FixForm)
            send = app.screen.query_one("#orch-send", Button)
            shown = [str(widget.content) for widget in app.screen.query(Static)]
            self.assertIn(protocol.COMMENT_FORMAT, shown)
            await self.type(app, pilot, "#orch-comments", "no place")
            self.assertTrue(send.disabled)
            self.assertIn(protocol.COMMENT_FORMAT, text(app, ".orch-modal-status"))
            lines = "src/example_cli.py:3: Say why.\n\ndocs/usage.md: Add it.\n"
            await self.type(app, pilot, "#orch-comments", lines)
            self.assertFalse(send.disabled)
            app.screen.query_one("#orch-pick-r2-1", Checkbox).value = True
            await pilot.pause()
            await self.click(app, pilot, "#orch-send")
            sent = {
                "run_id": run_id,
                "head": "b" * 40,
                "round": 1,
                "message": "",
                "comments": protocol.parse_comments(lines)[0],
                "findings": [{"agent_id": "r2", "number": 1}],
            }
            self.assertEqual(self.writes(fake), [("orch_fix", sent)])

    async def test_comments_or_findings_stand_in_for_a_needed_message(self):
        async with self.dashboard("ready") as (app, pilot, fake, panel):
            result = fake._runs[-1].view["result"]
            result["reviews"][1]["decision"] = "approve"
            self.change(fake)
            await self.refresh(app, pilot, panel)
            await self.press(app, pilot, "f")
            send = app.screen.query_one("#orch-send", Button)
            self.assertTrue(send.disabled)
            await self.type(app, pilot, "#orch-comments", "docs/usage.md: Add it.")
            self.assertFalse(send.disabled)
            await self.type(app, pilot, "#orch-comments", "")
            self.assertTrue(send.disabled)
            app.screen.query_one("#orch-pick-r2-1", Checkbox).value = True
            await pilot.pause()
            await self.click(app, pilot, "#orch-send")
            payload = self.writes(fake)[0][1]
            self.assertEqual(payload["findings"], [{"agent_id": "r2", "number": 1}])
            self.assertNotIn("comments", payload)

    async def test_only_so_many_findings_can_be_ticked(self):
        async with self.dashboard("ready") as (app, pilot, fake, panel):
            result = fake._runs[-1].view["result"]
            finding = result["reviews"][1]["findings"][0]
            result["reviews"][0]["findings"] = [finding]
            result["reviews"][1]["findings"] = [finding] * protocol.PICKED
            self.change(fake)
            await self.refresh(app, pilot, panel)
            await self.press(app, pilot, "f")
            for box in app.screen.query(Checkbox):
                box.value = True
            await pilot.pause()
            self.assertTrue(app.screen.query_one("#orch-send", Button).disabled)
            self.assertIn(f"at most {protocol.PICKED}", text(app, ".orch-modal-status"))

    async def test_a_fix_that_was_not_adopted_is_offered_again_whole(self):
        # A file comment on a path with ":" cannot be read back from its line.
        comments = [
            {"path": "src/example_cli.py", "side": "old", "line": 2, "text": "Keep."},
            {"path": "a: b.md", "side": "new", "line": None, "text": "Say it."},
        ]
        picks = [{"agent_id": "r2", "number": 1}]
        async with self.dashboard("ready") as (app, pilot, fake, panel):
            self.change(
                fake,
                unused_message="Greet by name.",
                unused_comments=comments,
                unused_findings=picks,
            )
            await self.refresh(app, pilot, panel)
            shown = text(app, "#orch-result")
            for expected in (
                protocol.UNUSED_TEXT,
                "Greet by name.",
                *map(protocol.comment_line, comments),
                "Finding r2:1",
            ):
                self.assertIn(expected, shown)
            await self.press(app, pilot, "f")
            self.assertTrue(app.screen.query_one("#orch-pick-r2-1", Checkbox).value)
            await self.click(app, pilot, "#orch-send")
            payload = self.writes(fake)[0][1]
            self.assertEqual(payload["message"], "Greet by name.")
            self.assertEqual(payload["comments"], comments)
            self.assertEqual(payload["findings"], picks)

    async def test_the_new_windows_fit_and_need_no_developer_logging(self):
        for size in SIZES:
            async with self.dashboard("ready", size=size) as (app, pilot, fake, panel):
                if panel.has_class("-narrow"):
                    await self.press(app, pilot, "enter")
                await self.press(app, pilot, "f")
                self.on_screen(app, "#orch-text", "#orch-send", "#orch-cancel")
                body = app.screen.query_one(".orch-modal-body")
                self.assertGreaterEqual(body.region.height, 3)
        with patch.object(tui_orch.constants, "DEBUG", True):
            async with self.dashboard("ready") as (app, pilot, fake, panel):
                await self.press(app, pilot, "f")
                self.assertEqual(len(app.screen_stack), 1)
            async with self.dashboard("plan") as (app, pilot, fake, panel):
                await self.press(app, pilot, "p")
                await self.click(app, pilot, "#orch-revise")
                self.assertIsInstance(app.screen, tui_orch._PlanReview)
                await self.press(app, pilot, "escape")
                await self.ask(app, pilot, fake, panel, 1)
                await self.press(app, pilot, "r")
                self.assertEqual(len(app.screen_stack), 1)

    async def test_the_new_refusals_are_explained(self):
        def said(code):
            status = text(app, ".orch-modal-status")
            self.assertIn(factory_client.ERRORS[code], status)

        async with self.dashboard("ready") as (app, pilot, fake, panel):
            fake.fail_next("bad-comment", "orch_fix")
            await self.press(app, pilot, "f")
            await self.click(app, pilot, "#orch-send")
            said("bad-comment")
            await self.press(app, pilot, "escape", "a")
            await self.page_through(app, pilot)
            for box in app.screen.query(Checkbox):
                box.value = True
            await pilot.pause()
            fake.fail_next("checks-changed", "orch_apply")
            await self.click(app, pilot, "#orch-apply-confirm")
            said("checks-changed")
        async with self.dashboard("plan") as (app, pilot, fake, panel):
            fake.fail_next("revisions-used", "orch_revise")
            await self.press(app, pilot, "p")
            await self.click(app, pilot, "#orch-revise")
            await self.type(app, pilot, "#orch-text", "Again.")
            await self.click(app, pilot, "#orch-send")
            said("revisions-used")
            await self.press(app, pilot, "escape")
            await self.ask(app, pilot, fake, panel, 1)
            fake.fail_next("answer-required", "orch_answer")
            await self.press(app, pilot, "r")
            await self.type(app, pilot, "#orch-text", "Yes.")
            await self.click(app, pilot, "#orch-send")
            said("answer-required")
            await self.press(app, pilot, "escape", "n")
            await self.type(app, pilot, "#orch-goal", "Check the docs.")
            app.screen.query_one("#orch-model", Select).value = "example-a/sol"
            await pilot.pause()
            fake.fail_next("orch-checks", "orch_start")
            await self.click(app, pilot, "#orch-start")
            said("orch-checks")


if __name__ == "__main__":
    unittest.main()

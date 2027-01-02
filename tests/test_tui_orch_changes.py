"""Textual Factory orchestrator view: the changes a user asks for."""

import unittest
from unittest.mock import patch

from oc_box import factory_orch_protocol as protocol

try:
    from tui_orch_support import AVAILABLE, WORKSPACE, OrchestratorViewCase, text
except ImportError:
    from tests.tui_orch_support import AVAILABLE, WORKSPACE, OrchestratorViewCase, text

if AVAILABLE:
    from textual.widgets import Button, Checkbox, DataTable, Select, Static, TextArea

    from oc_box import tui_orch

needs_recovery = unittest.skipUnless(
    "orch_recover" in protocol.WRITE_ACTIONS, "needs the recovery contract"
)


@unittest.skipUnless(AVAILABLE, "Textual is not installed")
class OrchestratorChangeTests(OrchestratorViewCase):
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

    async def test_a_failed_builder_is_retried_or_dropped_as_offered(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            run_id = fake.run_ids[0]
            app.query_one("#orch-agents", DataTable).move_cursor(row=1)
            await self.settle(app, pilot)
            retry = app.query_one("#orch-do-retry")
            self.assertFalse(retry.display)
            fake.hold(run_id, "t1")
            await self.refresh(app, pilot, panel)
            self.assertTrue(retry.display)
            self.assertIn(protocol.REASON_TEXT["agent"], text(app, "#orch-agent"))
            await self.press(app, pilot, "e")
            self.assertIsInstance(app.screen, tui_orch._TextInput)
            await self.click(app, pilot, "#orch-send")  # the message is optional
            sent = {"run_id": run_id, "agent_id": "t1", "attempt": 2, "message": ""}
            self.assertEqual(self.writes(fake), [("orch_retry_agent", sent)])
            self.assertFalse(retry.display)

            fake.hold(run_id, "t1", no_retry=protocol.NO_RETRY_TEXT["budget"])
            await self.refresh(app, pilot, panel)
            self.assertFalse(retry.display)
            self.assertIn(protocol.NO_RETRY_TEXT["budget"], text(app, "#orch-agent"))
            await self.press(app, pilot, "x")
            self.assertIsInstance(app.screen, tui_orch._Confirm)
            await self.click(app, pilot, "#orch-confirm")
            stopped = ("orch_stop_agent", {"run_id": run_id, "agent_id": "t1"})
            self.assertEqual(self.writes(fake)[1:], [stopped])

    async def test_a_fix_round_is_started_followed_and_its_result_applied(self):
        async with self.dashboard("ready") as (app, pilot, fake, panel):
            run_id = fake.run_ids[0]
            fix = app.query_one("#orch-do-fix")
            self.assertTrue(fix.display)
            await self.press(app, pilot, "f")
            self.assertIsInstance(app.screen, tui_orch._TextInput)
            self.assertIn("150 model requests", text(app, ".orch-modal-body Static"))
            self.assertEqual(self.writes(fake), [])
            await self.click(app, pilot, "#orch-send")  # the message is optional
            sent = {"run_id": run_id, "head": "b" * 40, "round": 1, "message": ""}
            self.assertEqual(self.writes(fake), [("orch_fix", sent)])
            running = protocol.round_text("fix", 1, None)
            self.assertIn(running, text(app, "#orch-head"))
            self.assertFalse(fix.display)
            await self.press(app, pilot, "X")
            self.assertIn("previous result is kept", text(app, ".orch-modal-body Static"))
            await self.press(app, pilot, "escape")

            fake.end_round(run_id)
            await self.refresh(app, pilot, panel)
            shown = text(app, "#orch-result")
            for expected in ("Changed by the fix rounds", "On the first result:"):
                self.assertIn(expected, shown)
            await self.press(app, pilot, "a")
            await self.page_through(app, pilot)
            for box in app.screen.query(Checkbox):
                box.value = True
            await pilot.pause()
            await self.click(app, pilot, "#orch-apply-confirm")
            action, payload = self.writes(fake)[-1]
            self.assertEqual(action, "orch_apply")
            self.assertEqual((payload["head"], payload["result_round"]), ("c" * 40, 1))

    async def test_an_ssh_answer_is_on_the_run_and_the_apply_window(self):
        async with self.dashboard("ready") as (app, pilot, fake, panel):
            run = fake._runs[0]
            run.view["warnings"] = ["ssh-answer"]
            told = "Which?\nAnswer from the SSH view: [b]One."
            run.view["result"]["said"] = [told]
            fake._touch(run)
            await self.refresh(app, pilot, panel)
            warning = protocol.WARNING_TEXT["ssh-answer"]
            self.assertIn(warning, text(app, "#orch-head"))
            self.assertIn("SSH view: [b]One.", text(app, "#orch-result"))
            await self.press(app, pilot, "a")
            window = "\n".join(str(s.content) for s in app.screen.query(Static))
            self.assertIn(warning, window)
            self.assertIn("SSH view: [b]One.", window)

    async def test_a_result_is_moved_and_verified_again_after_confirmation(self):
        async with self.dashboard("ready") as (app, pilot, fake, panel):
            run = fake._runs[0]
            run_id = run.view["id"]
            self.assertFalse(app.query_one("#orch-do-move_onto").display)
            run.moved = True
            run.view["result"]["reviews"][0]["decision"] = "invalid"
            fake._touch(run)
            await self.refresh(app, pilot, panel)
            sent = {"run_id": run_id, "head": "b" * 40, "round": 1}
            await self.press(app, pilot, "M")
            self.assertIn("150 model requests", text(app, ".orch-modal-body Static"))
            self.assertEqual(self.writes(fake), [])
            await self.click(app, pilot, "#orch-confirm")
            self.assertEqual(self.writes(fake), [("orch_move", sent)])
            self.assertIn(
                protocol.round_text("move", 0, None), text(app, "#orch-head")
            )
            fake.end_round(run_id)
            await self.refresh(app, pilot, panel)
            self.assertIn("Moved from commit", text(app, "#orch-result"))
            await self.press(app, pilot, "V")
            await self.click(app, pilot, "#orch-confirm")
            again = ("orch_verify", sent | {"head": "c" * 40, "round": 2})
            self.assertEqual(self.writes(fake)[1:], [again])

    async def test_a_clean_result_needs_a_message_and_untested_is_said(self):
        async with self.dashboard("ready") as (app, pilot, fake, panel):
            run = fake._runs[0]
            result = run.view["result"]
            result["checks"] = []
            result["reviews"] = [
                {**review, "decision": "approve", "findings": []}
                for review in result["reviews"]
            ]
            result["apply"]["needs"] = []
            fake._touch(run)
            await self.refresh(app, pilot, panel)
            self.assertIn(protocol.NOT_TESTED_TEXT, text(app, "#orch-result"))
            await self.press(app, pilot, "a")
            warned = [str(s.content) for s in app.screen.query(Static)]
            self.assertIn(protocol.NOT_TESTED_TEXT, warned)
            await self.press(app, pilot, "escape")
            await self.press(app, pilot, "f")
            form = app.screen
            self.assertIn("say what to change", text(app, ".orch-modal-body Static"))
            self.assertTrue(form.query_one("#orch-send", Button).disabled)
            form.query_one("#orch-text", TextArea).load_text("Greet by name.")
            await pilot.pause()
            await self.click(app, pilot, "#orch-send")
            self.assertEqual(self.writes(fake)[-1][1]["message"], "Greet by name.")

    async def test_an_unused_fix_message_is_shown_and_offered_again(self):
        async with self.dashboard("ready") as (app, pilot, fake, panel):
            run_id = fake.run_ids[0]
            await self.press(app, pilot, "f")
            app.screen.query_one("#orch-text", TextArea).load_text("Greet by name.")
            await pilot.pause()
            await self.click(app, pilot, "#orch-send")
            fake.end_round(run_id, outcome="unchanged")
            await self.refresh(app, pilot, panel)
            shown = text(app, "#orch-result")
            self.assertIn(protocol.UNUSED_TEXT, shown)
            self.assertIn("Greet by name.", shown)
            await self.press(app, pilot, "f")
            box = app.screen.query_one("#orch-text", TextArea)
            self.assertEqual(box.text, "Greet by name.")

    async def test_a_move_does_not_count_in_the_number_of_a_fix_round(self):
        async with self.dashboard("ready") as (app, pilot, fake, panel):
            run = fake._runs[0]
            run.moved = True
            fake._touch(run)
            await self.refresh(app, pilot, panel)
            await self.press(app, pilot, "M")
            await self.click(app, pilot, "#orch-confirm")
            fake.end_round(run.view["id"])
            await self.refresh(app, pilot, panel)
            await self.press(app, pilot, "f")
            app.screen.query_one("#orch-text", TextArea).load_text("Greet by name.")
            await pilot.pause()
            await self.click(app, pilot, "#orch-send")
            self.assertEqual(self.writes(fake)[-1][1]["round"], 2)
            self.assertEqual(text(app, "#notice"), "Fix round 1 requested.")

    async def test_model_usage_is_shown_for_the_run_and_the_selected_agent(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            app.query_one("#orch-agents", DataTable).move_cursor(row=1)
            await self.settle(app, pilot)
            self.assertNotIn("Used:", text(app, "#orch-head"))
            fake.meter(fake.run_ids[0])
            await self.refresh(app, pilot, panel)
            total = "12 of 300 requests \u00b7 about 80k of 8M tokens"
            self.assertIn(f"Used: {total}", text(app, "#orch-head"))
            own = "used 12 requests \u00b7 about 80k tokens"
            self.assertIn(own, text(app, "#orch-agent"))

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

    async def test_developer_logging_disables_text_entry(self):
        async with self.dashboard() as (app, pilot, fake, panel):
            with patch.object(tui_orch.constants, "DEBUG", True):
                await self.press(app, pilot, "n", "r")
            self.assertEqual(len(app.screen_stack), 1)
            fake.ensure.assert_not_called()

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

    async def test_the_plan_says_how_its_checks_did_on_the_unchanged_code(self):
        async with self.dashboard("plan") as (app, pilot, fake, panel):
            run = fake._runs[-1]
            run.view["plan"]["checks"][0]["baseline"] = "failed"
            fake._touch(run)
            await self.refresh(app, pilot, panel)
            self.assertIn("(fails on the unchanged code):", text(app, "#orch-plan"))

    async def test_a_kept_failed_run_is_discarded_even_while_it_loads(self):
        async with self.dashboard("ready") as (app, pilot, fake, panel):
            run = fake._runs[-1]
            run.view.update(state="failed", reason="checks", result=None)
            fake._touch(run)
            run.view["summary"] = f"Check failed: Unit{protocol.KEPT_SUFFIX}"
            await self.refresh(app, pilot, panel)
            await self.press(app, pilot, "D")
            self.assertIn("kept changes", text(app, ".orch-modal-body Static"))
            self.assertFalse(app.screen.query_one("#orch-confirm", Button).disabled)

    async def test_a_changed_plan_cannot_be_approved(self):
        async with self.dashboard("plan") as (app, pilot, fake, panel):
            await self.press(app, pilot, "a")
            run = fake._runs[-1]
            run.view["plan"]["revision"] = 2
            fake._touch(run)
            await self.refresh(app, pilot, panel)
            self.assertTrue(app.screen.query_one("#orch-approve", Button).disabled)
            self.assertIn("plan changed", text(app, ".orch-modal-status"))

    async def test_a_run_that_needs_recovery_meanwhile_cannot_be_discarded(self):
        async with self.dashboard("ready") as (app, pilot, fake, panel):
            await self.press(app, pilot, "D")
            self.assertFalse(app.screen.query_one("#orch-confirm", Button).disabled)
            fake._runs[-1].interrupted = True  # an apply elsewhere did not finish
            fake._touch(fake._runs[-1])
            await self.refresh(app, pilot, panel)
            self.assertTrue(app.screen.query_one("#orch-confirm", Button).disabled)
            self.assertEqual(fake.calls, [])

    async def test_a_finished_run_is_deleted_only_after_confirming(self):
        async with self.dashboard("failed", size=(60, 20)) as (app, pilot, fake, panel):
            run_id, second = fake.run_ids[:2]
            await self.press(app, pilot, "enter")
            self.assertTrue(panel.has_class("-detail"))
            self.assertTrue(app.query_one("#orch-do-delete_run").display)
            await self.press(app, pilot, "delete")
            said = text(app, ".orch-modal-body Static")
            self.assertIn("Record and kept changes go for good.", said)
            self.assertIn("Your checkout is not changed.", said)
            self.assertIn(protocol.REPORTS_KEPT_TEXT, said)
            self.assertEqual(app.screen.focused.id, "orch-cancel")
            await self.click(app, pilot, "#orch-cancel")
            self.assertEqual(fake.calls, [])
            await self.press(app, pilot, "delete")
            await self.click(app, pilot, "#orch-confirm")
            self.assertEqual(
                fake.calls, [("orch_delete", {"run_id": run_id, "kept": True})]
            )
            self.assertEqual(len(app.screen_stack), 1)
            self.assertEqual(panel._selected, second)
            self.assertNotIn(run_id, [row["id"] for row in panel.snapshot["runs"]])
            self.assertFalse(panel.has_class("-detail"))
            self.assertIn("Removed from the list.", text(app, "#notice"))
            await self.press(app, pilot, "delete")  # this one keeps no work
            said = text(app, ".orch-modal-body Static")
            self.assertIn("Its record goes for good.", said)

    async def test_only_a_removable_run_can_be_deleted(self):
        async with self.dashboard("ready") as (app, pilot, fake, panel):
            run = fake._runs[-1]
            for state in protocol.RUN_STATES:
                with self.subTest(state=state):
                    run.view.update(state=state, result=None, plan=None)
                    fake._touch(run)
                    await self.refresh(app, pilot, panel)
                    offered = state in protocol.REMOVABLE_STATES
                    button = app.query_one("#orch-do-delete_run")
                    self.assertEqual(button.display, offered)
                    if not offered:
                        await self.press(app, pilot, "delete")
                        self.assertEqual(len(app.screen_stack), 1)
        async with self.dashboard("failed", read_only=True) as (app, pilot, fake, _):
            self.assertFalse(app.query_one("#orch-do-delete_run").display)
            await self.press(app, pilot, "delete")
            self.assertEqual((len(app.screen_stack), fake.calls), (1, []))

    async def test_a_run_that_changed_meanwhile_is_not_deleted(self):
        async with self.dashboard("failed") as (app, pilot, fake, panel):
            run = fake._runs[-1]
            await self.press(app, pilot, "delete")
            run.view.update(state="verifying")  # a round started elsewhere
            fake._touch(run)
            await self.refresh(app, pilot, panel)
            self.assertTrue(app.screen.query_one("#orch-confirm", Button).disabled)
            self.assertIn("no longer possible", text(app, ".orch-modal-status"))
        async with self.dashboard("failed") as (app, pilot, fake, panel):
            await self.press(app, pilot, "delete")
            fake.fail_next("not-removable")  # changed since the last read
            await self.click(app, pilot, "#orch-confirm")
            self.assertIn("can be removed", text(app, ".orch-modal-status"))
            self.assertEqual(len(fake.run_ids), 3)

    async def test_deleting_never_loses_more_than_was_said(self):
        async with self.dashboard("failed") as (app, pilot, fake, panel):
            run = fake._runs[-1]
            kept = run.view["summary"]
            run.view["reason"] = "conflicts"
            fake._touch(run)
            await self.refresh(app, pilot, panel)
            await self.press(app, pilot, "delete")
            self.assertFalse(app.screen.query_one("#orch-confirm", Button).disabled)
            run.view["reason"] = "checks"
            fake._touch(run)
            self.assertEqual(run.view["summary"], kept)
            await self.refresh(app, pilot, panel)
            self.assertTrue(app.screen.query_one("#orch-confirm", Button).disabled)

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
            self.assertIn("Discarding is offered once the apply is recovered.", head)
            self.assertFalse(app.query_one("#orch-do-discard").display)
            await self.press(app, pilot, "D")
            self.assertEqual(len(app.screen_stack), 1)
            await self.press(app, pilot, "R")
            self.assertEqual(app.screen.focused.id, "orch-cancel")
            await self.click(app, pilot, "#orch-confirm")
            self.assertEqual(fake.calls, [("orch_recover", {"run_id": run_id})])
            self.assertFalse(app.query_one("#orch-do-recover").display)


if __name__ == "__main__":
    unittest.main()

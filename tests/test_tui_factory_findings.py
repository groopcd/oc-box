"""Textual Factory section: stages, findings and patch proposals."""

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
        REVIEWER_SESSION,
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
        GOAL,
        IMPLEMENTATION,
        NEW_RUN,
        OTHER,
        REVIEWER_SESSION,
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
class FactoryFindingTests(FactoryDashboardCase):
    async def test_versioned_stages_show_dependencies_and_keep_the_complete_sibling(
        self,
    ):
        api = _Factory("finding_target", "cancel_run", "reconcile_run")
        api.complete_step("coder")
        run = api.view["runs"][0]
        legacy = deepcopy(run)
        legacy.update(id=NEW_RUN, label="Legacy review")
        api.view["runs"].append(legacy)
        run["steps"][1].update(
            state="uncertain", model="sample/two#low", session_id=REVIEWER_SESSION
        )
        run.update(
            state="uncertain",
            workflow_version=1,
            stages=[
                {"id": stage, "label": label, "state": state, "depends_on": deps}
                for stage, label, state, deps in (
                    ("pin-diff", "Pin committed diff", "complete", []),
                    ("coder", "Implementation reviewer", "complete", ["pin-diff"]),
                    ("reviewer", "Independent reviewer", "uncertain", ["pin-diff"]),
                    (
                        "collect-findings",
                        "Collect verified findings",
                        "blocked",
                        ["coder", "reviewer"],
                    ),
                )
            ],
        )
        async with self.dashboard(api, size=(80, 24)) as (app, pilot, _):
            await pilot.press("8")
            panel = app.query_one(tui_factory.FactoryPanel)
            details = panel.query_one("#factory-run-details", Static)
            scroll = panel.query_one("#factory-details-scroll")
            table = panel.query_one(DataTable)
            displayed = str(details.content)
            for line in (
                "Review stages · workflow v1",
                "Pin committed diff · Complete",
                "Implementation reviewer · Complete · sample/one",
                "Independent reviewer · Uncertain · sample/two#low",
                "Collect verified findings · Blocked",
                "Depends on: Implementation reviewer, Independent reviewer",
            ):
                self.assertIn(line, displayed)
            self.assertEqual(displayed.count("Depends on: Pin committed diff"), 2)
            start_reconcile = panel.query_one("#factory-reconcile_run", Button).request
            self.assertTrue(panel._can_dispatch(start_reconcile))
            self.assertTrue(panel.query_one("#factory-cancel_run", Button).disabled)
            self.assertFalse(
                panel.query_one("#factory-findings-reviewer", Button).display
            )

            panel.query_one("#factory-findings-coder", Button).focus()
            await pilot.press("tab", "end")
            self.assertTrue(scroll.has_focus)
            self.assertGreater(scroll.scroll_target_y, 0)
            await pilot.press("shift+tab", "enter")
            await self.settle(app, pilot)
            body = app.screen.query_one("#factory-findings-text", Static)
            self.assertIn("coder private finding", str(body.content))
            self.assertEqual(api.findings_calls[-1][3:6], (RUN, "coder", GENERATION))
            await pilot.press("escape")
            self.assertEqual(panel._current_run()["id"], RUN)

            table.move_cursor(row=1)
            self.assertFalse(panel._can_dispatch(start_reconcile))
            await pilot.pause()
            self.assertEqual(scroll.scroll_target_y, 0)
            self.assertIn("Legacy review", str(details.content))
            self.assertIn(
                "Implementation reviewer · sample/one · complete", str(details.content)
            )
            self.assertNotIn("Review stages", str(details.content))
            self.assertNotIn("Collect verified findings", str(details.content))

    async def test_implementation_shows_only_reviewer_findings_and_verified_host_approval(
        self,
    ):
        api = _implementation_coordinator()
        digest = "c" * 64
        stage_data = (
            ("plan", "Plan the one-file change", []),
            ("implement", "Seal the replacement", ["plan"]),
            ("reviewer", "Correctness reviewer", ["implement"]),
            ("independent_reviewer", "Independent regression reviewer", ["implement"]),
            ("test", "Run isolated Python tests", ["implement"]),
            (
                "approve",
                "Approve the exact candidate",
                ["reviewer", "independent_reviewer", "test"],
            ),
        )
        steps = [
            {
                "id": role,
                "label": label,
                "state": "complete",
                "model": model,
                "session_id": session,
            }
            for (role, label, _), model, session in zip(
                stage_data,
                (
                    IMPLEMENTATION["implementer"],
                    IMPLEMENTATION["implementer"],
                    IMPLEMENTATION["reviewer"],
                    IMPLEMENTATION["independent_reviewer"],
                ),
                ("ses_plan", "ses_implement", SESSION, REVIEWER_SESSION),
            )
        ]
        stages = [
            {"id": role, "label": label, "state": "complete", "depends_on": deps}
            for role, label, deps in stage_data
        ]
        stages[2].update(outcome="accepted")
        stages[3].update(outcome="accepted")
        stages[4].update(outcome="passed")
        stages[5].update(state="awaiting_approval")
        run = {
            "id": RUN,
            "workflow": "python-implementation",
            "workflow_version": 1,
            "state": "awaiting_approval",
            "label": "Python implementation",
            "base": IMPLEMENTATION["base"],
            "path": IMPLEMENTATION["path"],
            "test_image": IMPLEMENTATION["image"],
            "test_result": "passed",
            "digest": digest,
            "patch_available": True,
            "stages": stages,
            "steps": steps,
            "goal": GOAL,
            "patch": "private patch fixture",
        }
        api.view["runs"] = [run]
        for step in steps[2:]:
            role = step["id"]
            api.findings[role] = {
                "run_id": RUN,
                "role": role,
                "session_id": step["session_id"],
                "model": step["model"],
                "text": f"Verified {role} finding",
                "truncated": False,
            }
        async with self.dashboard(api, read_only=True) as (app, pilot, _):
            await pilot.press("8")
            panel = app.query_one(tui_factory.FactoryPanel)
            details = panel.query_one("#factory-run-details", Static)
            self.assertFalse(
                panel.query_one("#factory-start_implementation", Button).display
            )
            self.assertFalse(panel.query_one("#factory-findings-coder", Button).display)
            self.assertFalse(panel.query("#factory-findings-implement"))
            for line in (
                "Implementation stages · workflow v1",
                "Plan the one-file change · Complete",
                "Correctness reviewer · Complete · sample/correctness · Accepted",
                "Run isolated Python tests · Complete · Passed",
                "Depends on: Correctness reviewer, Independent regression reviewer, Run isolated Python tests",
                f"oc-box factory inspect-edit {RUN}",
                f"oc-box factory approve-edit {RUN} --digest {digest}",
                "The test result is self-reported, so read the patch before approving.",
            ):
                self.assertIn(line, str(details.content))
            self.assertNotIn("oc-box factory test-edit", str(details.content))
            self.assertNotIn(GOAL, str(details.content))
            self.assertNotIn("private patch fixture", str(details.content))

            for role, session in (
                ("reviewer", SESSION),
                ("independent_reviewer", REVIEWER_SESSION),
            ):
                panel.query_one(f"#factory-findings-{role}", Button).focus()
                await pilot.press("enter")
                await self.settle(app, pilot)
                body = app.screen.query_one("#factory-findings-text", Static)
                self.assertIn(f"Verified {role} finding", str(body.content))
                self.assertIn(f"--session {session}", str(body.content))
                self.assertEqual(api.findings_calls[-1][3:6], (RUN, role, GENERATION))
                await pilot.press("escape")

            stages[3].update(state="uncertain", outcome=None)
            steps[3].update(state="uncertain")
            stages[5].update(state="blocked")
            run.update(state="uncertain", patch_available=False)
            panel.refresh_snapshot()
            await self.settle(app, pilot)
            self.assertTrue(
                panel.query_one("#factory-findings-reviewer", Button).display
            )
            self.assertFalse(
                panel.query_one(
                    "#factory-findings-independent_reviewer", Button
                ).display
            )
            self.assertFalse(panel.query_one("#factory-reconcile_run", Button).display)
            self.assertNotIn("approve-edit", str(details.content))
            self.assertEqual(api.calls, [])

    async def test_completed_roles_open_literal_scrollable_findings_off_loop(self):
        api = _Factory("finding_target")
        api.complete_step("coder")
        api.findings["coder"].update(
            text="[bold]literal[/bold]\x1b[31m\n" + "line of evidence\n" * 30,
            truncated=True,
        )
        async with self.dashboard(api, read_only=True, size=(80, 24)) as (
            app,
            pilot,
            root,
        ):
            draft = app.query_one("#session-search", Input)
            draft.value = "unfinished session filter"
            await pilot.press("8")
            panel = app.query_one(tui_factory.FactoryPanel)
            table = panel.query_one(DataTable)
            coder = panel.query_one("#factory-findings-coder", Button)
            reviewer = panel.query_one("#factory-findings-reviewer", Button)
            self.assertTrue(coder.display)
            self.assertFalse(reviewer.display)
            self.assertFalse(api.findings_calls)

            table.focus()
            await pilot.press("tab", "enter")
            await self.settle(app, pilot)
            body = app.screen.query_one("#factory-findings-text", Static)
            content = str(body.content)
            self.assertIn("[bold]literal[/bold]", content)
            self.assertIn(f"Native session: {SESSION}", content)
            self.assertIn(f"oc-box web --read-only --session {SESSION}\n", content)
            self.assertIn("Preview truncated.", content)
            self.assertNotIn("\x1b", content)
            scroll = app.screen.query_one("#factory-findings-scroll")
            self.assertTrue(scroll.has_focus)
            await pilot.press("end")
            self.assertGreater(scroll.scroll_target_y, 0)
            self.assertEqual(
                api.findings_calls[-1][:-1],
                (
                    app.backend.box,
                    root / "workspace.json",
                    {"id": WORKSPACE},
                    RUN,
                    "coder",
                    GENERATION,
                ),
            )
            self.assertNotEqual(api.findings_calls[-1][-1], threading.get_ident())
            self.assertEqual(app.backend.lookups[0][0], WORKSPACE)
            self.assertNotEqual(app.backend.lookups[0][1], threading.get_ident())

            await pilot.press("escape")
            self.assertEqual(str(body.content), "")
            self.assertEqual(panel._current_run()["id"], RUN)
            self.assertEqual(draft.value, "unfinished session filter")

            api.complete_step("reviewer")
            panel.refresh_snapshot()
            await self.settle(app, pilot)
            reviewer.focus()
            await pilot.press("enter")
            await self.settle(app, pilot)
            body = app.screen.query_one("#factory-findings-text", Static)
            self.assertIn("reviewer private finding", str(body.content))
            self.assertIn(f"Native session: {REVIEWER_SESSION}", str(body.content))
            self.assertIn(
                f"oc-box web --read-only --session {REVIEWER_SESSION}\n",
                str(body.content),
            )
            self.assertNotIn(f"--session {SESSION}", str(body.content))
            self.assertNotIn("line of evidence", str(body.content))
            self.assertEqual(api.findings_calls[-1][3:6], (RUN, "reviewer", GENERATION))

            # Replacing the socket owner expires a displayed result, including
            # when a help screen covers the findings.
            app.action_clipboard_help()
            api.view["generation"] = "e" * 32
            panel.refresh_snapshot()
            await self.settle(app, pilot)
            self.assertEqual(str(body.content), "")
            app.action_clipboard_help()
            await pilot.pause()
            self.assertFalse(app.screen.query("#factory-findings-text"))
            self.assertEqual(list(root.iterdir()), [])

    async def test_findings_refuse_foreign_reply_or_registry_and_ineligible_run(self):
        api = _Factory("finding_target")
        api.complete_step("coder")
        async with self.dashboard(api) as (app, pilot, root):
            await pilot.press("8")
            panel = app.query_one(tui_factory.FactoryPanel)
            button = panel.query_one("#factory-findings-coder", Button)

            async def check_unavailable():
                button.focus()
                await pilot.press("enter")
                await self.settle(app, pilot)
                body = app.screen.query_one("#factory-findings-text", Static)
                self.assertEqual(
                    str(body.content),
                    "Verified findings are unavailable for this step.",
                )
                await pilot.press("escape")

            for key, value in (
                ("run_id", NEW_RUN),
                ("role", "reviewer"),
                ("session_id", REVIEWER_SESSION),
                ("model", "sample/foreign"),
            ):
                with (
                    self.subTest(key=key),
                    patch.dict(api.findings["coder"], {key: value}),
                ):
                    await check_unavailable()

            # The socket may have been replaced before the next snapshot.
            with patch.dict(api.view, {"generation": "e" * 32}):
                await check_unavailable()
            self.assertEqual(api.findings_calls[-1][5], GENERATION)

            count = len(api.findings_calls)
            with patch.object(
                app.backend.box,
                "find_workspace",
                return_value=(root / "foreign.json", {"id": OTHER}),
            ):
                await check_unavailable()
            self.assertEqual(len(api.findings_calls), count)

            run = api.view["runs"][0]
            run["workflow"] = "patch-proposal"
            panel.refresh_snapshot()
            await self.settle(app, pilot)
            self.assertFalse(button.display)
            run["workflow"] = "diff-review"
            api.view["capabilities"].clear()
            panel.refresh_snapshot()
            await self.settle(app, pilot)
            self.assertFalse(button.display)

    async def test_delayed_findings_cannot_repopulate_after_selection_or_service_changes(
        self,
    ):
        for change in ("run", "workspace", "offline", "generation"):
            with self.subTest(change=change):
                api = _Factory("finding_target")
                api.complete_step("coder")
                api.view["runs"].append({"id": NEW_RUN, "workflow": "diff-review"})
                loop = asyncio.get_running_loop()
                started = asyncio.Event()
                release = threading.Event()
                read_findings = api.read_findings

                def delayed_read(*args, **kwargs):
                    finding = read_findings(*args, **kwargs)
                    loop.call_soon_threadsafe(started.set)
                    if not release.wait(timeout=10):
                        raise TimeoutError
                    return finding

                async with self.dashboard(api) as (app, pilot, _):
                    await pilot.press("8")
                    panel = app.query_one(tui_factory.FactoryPanel)
                    with patch.object(api, "read_findings", side_effect=delayed_read):
                        try:
                            panel.query_one("#factory-findings-coder", Button).focus()
                            await pilot.press("enter")
                            await asyncio.wait_for(started.wait(), timeout=5)
                            screen = app.screen
                            body = screen.query_one("#factory-findings-text", Static)
                            expired = asyncio.Event()
                            expire = screen.expire

                            def track_expiration():
                                expire()
                                expired.set()

                            with patch.object(
                                screen, "expire", side_effect=track_expiration
                            ):
                                if change == "run":
                                    panel.query_one(DataTable).move_cursor(row=1)
                                elif change == "workspace":
                                    app.query_one(
                                        "#workspace-picker", Select
                                    ).value = OTHER
                                else:
                                    if change == "offline":
                                        api.view = None
                                    else:
                                        api.view["generation"] = "e" * 32
                                    panel.refresh_snapshot()
                                await asyncio.wait_for(expired.wait(), timeout=5)
                        finally:
                            release.set()
                        await self.settle(app, pilot)
                    self.assertIsNot(app.screen, screen)
                    self.assertEqual(str(body.content), "")
                    self.assertEqual(app.query_one(TabbedContent).active, "factory")

    async def test_patch_proposal_watch_and_diff_review_use_separate_models(self):
        api = _Factory("start_review", "cancel_run", "reconcile_run", "approve_edit")
        digest = "ab" * 32
        image = "sha256:" + "cd" * 32
        proposal_models = {
            "id": "patch-proposal",
            "label": "Python code proposal",
            "models": {"coder": "sample/edit", "reviewer": "sample/independent"},
        }
        api.view["workflows"].insert(0, proposal_models)
        proposal = {
            "id": RUN,
            "workflow": "patch-proposal",
            "label": "Python code proposal",
            "state": "awaiting_approval",
            "base": "a" * 40,
            "head": "",
            "path": "pkg/[literal].py",
            "digest": digest,
            "patch_available": True,
            "test_image": image,
            "test_result": "passed",
            "steps": [
                {"label": "Coder", "state": "completed"},
                {"label": "Independent reviewer", "state": "completed"},
            ],
            "candidate": "private candidate text",
            "prompt": "private prompt text",
        }
        api.view["runs"] = [proposal]
        async with self.dashboard(api) as (app, pilot, _):
            await pilot.press("8")
            panel = app.query_one(tui_factory.FactoryPanel)
            details = app.query_one("#factory-run-details", Static)
            workflows = app.query_one("#factory-workflows", Static)
            self.assertIn("sample/independent", str(workflows.content))
            for expected in (
                "Python code proposal · awaiting_approval",
                "Base: " + proposal["base"],
                "Path: pkg/[literal].py",
                f"Bound candidate digest: {digest}",
                "Isolated test: passed",
                f"Test image: {image}",
                f"oc-box factory inspect-edit {RUN}",
                f"oc-box factory approve-edit {RUN} --digest {digest}",
                "Independent reviewer",
            ):
                self.assertIn(expected, str(details.content))
            self.assertNotIn("private", str(details.content))
            self.assertFalse(panel.query("#factory-approve_edit"))
            self.assertTrue(panel.query_one("#factory-cancel_run", Button).disabled)
            self.assertEqual(api.calls, [])

            proposal.update(state="uncertain", digest="C" * 64, patch_available=False)
            proposal["steps"][1]["state"] = "uncertain"
            panel.refresh_snapshot()
            await self.settle(app, pilot)
            self.assertIn("Bound candidate digest: —", str(details.content))
            self.assertNotIn("inspect-edit", str(details.content))
            self.assertNotIn("approve-edit", str(details.content))
            self.assertIn(f"oc-box factory retire-edit {RUN}", str(details.content))
            self.assertFalse(panel.query_one("#factory-reconcile_run", Button).display)

            proposal["state"] = "running"
            panel.refresh_snapshot()
            await self.settle(app, pilot)
            await pilot.click("#factory-cancel_run")
            await self.settle(app, pilot)
            self.assertEqual(api.calls[-1][1:3], ("cancel_run", {"run_id": RUN}))

            await pilot.click("#factory-start_review")
            displayed = str(
                app.screen.query_one("#factory-approved-models", Static).content
            )
            self.assertIn("sample/two#low", displayed)
            self.assertNotIn("sample/independent", displayed)
            app.screen.query_one("#factory-base", Input).value = "main"
            app.screen.query_one("#factory-head", Input).value = "feature"
            await pilot.click("#factory-form-submit")
            await self.settle(app, pilot)
            self.assertEqual(
                api.calls[-1][2],
                {
                    "base": "main",
                    "head": "feature",
                    "source": "textual",
                    "coder": "sample/one",
                    "reviewer": "sample/two#low",
                },
            )

            api.view["workflows"] = [proposal_models]
            panel.refresh_snapshot()
            await self.settle(app, pilot)
            self.assertTrue(panel.query_one("#factory-start_review", Button).disabled)
            app.query_one("#workspace-picker", Select).value = OTHER
            await self.settle(app, pilot)
            self.assert_factory_offline(app)
            self.assertNotIn(proposal["path"], str(details.content))
            self.assertNotIn(image, str(details.content))

    async def test_proposal_test_stage_gates_host_guidance(self):
        api = _Factory("cancel_run", "test_edit", "approve_edit")
        digest = "ab" * 32
        image = "sha256:" + "cd" * 32
        run = {"id": RUN, "workflow": "patch-proposal", "path": "pkg/example.py"}
        api.view["runs"] = [run]
        cases = (
            ("awaiting_test", digest, True, "", "", True),
            ("test_queued", digest, True, image, "queued", False),
            ("testing", digest, True, image, "running", False),
            ("test_failed", digest, True, image, "failed", True),
            ("test_failed", digest, False, image, "failed", False),
            ("test_failed", digest + "\n", True, image, "failed", False),
            ("awaiting_approval", digest, True, "", "", False),
            ("awaiting_approval", digest, True, image, "unverified", False),
            ("awaiting_approval", digest, True, image.upper(), "PASSED", False),
            ("awaiting_approval", digest, True, image + "\n", ["passed"], False),
            ("changes_requested", digest, True, image, "passed", False),
            ("approved", digest, True, image, "passed", False),
            ("retired", digest, False, image, "unverified", False),
        )
        async with self.dashboard(api) as (app, pilot, _):
            await pilot.press("8")
            panel = app.query_one(tui_factory.FactoryPanel)
            details = app.query_one("#factory-run-details", Static)
            for state, bound, available, test_image, result, can_test in cases:
                with self.subTest(
                    state=state, digest=bound, patch_available=available, result=result
                ):
                    run.update(
                        state=state,
                        digest=bound,
                        patch_available=available,
                        test_image=test_image,
                        test_result=result,
                    )
                    panel.refresh_snapshot()
                    await self.settle(app, pilot)
                    text = str(details.content).splitlines()
                    self.assertIn(f"{RUN} · {state}", text)
                    self.assertIn(
                        f"Test image: {image if test_image == image else '—'}", text
                    )
                    expected_result = (
                        result
                        if result
                        in ("queued", "running", "failed", "unverified", "passed")
                        else "—"
                    )
                    self.assertIn(f"Isolated test: {expected_result}", text)
                    commands = "\n".join(text)
                    self.assertEqual("oc-box factory test-edit" in commands, can_test)
                    if can_test:
                        self.assertIn(
                            f"oc-box factory test-edit {RUN} --digest {digest} --image sha256:IMAGE_ID",
                            commands,
                        )
                    self.assertNotIn("oc-box factory approve-edit", commands)
                    self.assertTrue(
                        panel.query_one("#factory-cancel_run", Button).disabled
                    )
            self.assertFalse(panel.query("#factory-test_edit"))
            self.assertFalse(panel.query("#factory-approve_edit"))
            self.assertEqual(api.calls, [])

    async def test_role_names_and_labels_match_the_stage_lists(self):
        api = _implementation_coordinator()
        api.view["capabilities"].append("configure_review")
        for role in ("coder", "reviewer"):
            api.complete_step(role)

        def labels(screen):
            return [str(label.content) for label in screen.query("Label")]

        async with self.dashboard(api) as (app, pilot, _):
            await pilot.press("8")
            panel = app.query_one(tui_factory.FactoryPanel)
            self.assertEqual(
                [
                    str(button.label)
                    for button in panel.query("#factory-findings Button")
                    if button.display
                ],
                ["Implementation reviewer findings", "Independent reviewer findings"],
            )
            summary = str(panel.query_one("#factory-workflows", Static).content)
            self.assertIn(
                "Implementation reviewer: sample/one · Independent reviewer: sample/two#low",
                summary,
            )
            self.assertIn("Python implementation · Models chosen per run", summary)
            await pilot.click("#factory-configure_review")
            self.assertEqual(
                labels(app.screen),
                [
                    "Implementation reviewer (provider/model#variant)",
                    "Independent reviewer (provider/model#variant)",
                ],
            )
            await pilot.press("escape")
            await pilot.click("#factory-start_review")
            self.assertEqual(
                str(app.screen.query_one("#factory-approved-models", Static).content),
                "Implementation reviewer: sample/one\nIndependent reviewer: sample/two#low",
            )
            await pilot.press("escape")

        _add_catalog(api)
        async with self.dashboard(api) as (app, pilot, _):
            await pilot.press("8")
            for action, roles in (
                ("start_review", ("Implementation reviewer", "Independent reviewer")),
                (
                    "start_implementation",
                    (
                        "Implementer",
                        "Correctness reviewer",
                        "Independent regression reviewer",
                    ),
                ),
            ):
                await pilot.click(f"#factory-{action}")
                await self.settle(app, pilot)
                self.assertEqual(
                    [text for text in labels(app.screen) if "override" in text],
                    [f"{role} override (optional)" for role in roles],
                )
                await pilot.press("escape")
                await self.settle(app, pilot)

    async def test_proposal_approval_guidance_says_the_test_is_self_reported(self):
        api = _Factory("approve_edit")
        api.view["runs"] = [
            {
                "id": RUN,
                "workflow": "patch-proposal",
                "state": "awaiting_approval",
                "path": "pkg/example.py",
                "digest": "ab" * 32,
                "patch_available": True,
                "test_image": "sha256:" + "cd" * 32,
                "test_result": "passed",
            }
        ]
        async with self.dashboard(api) as (app, pilot, _):
            await pilot.press("8")
            details = str(app.query_one("#factory-run-details", Static).content)
            self.assertIn("oc-box factory approve-edit", details)
            self.assertIn("self-reported, so read the patch", details)


if __name__ == "__main__":
    unittest.main()

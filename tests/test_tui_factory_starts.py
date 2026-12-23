"""Textual Factory section: starting reviews and implementations."""

import asyncio
import threading
import unittest
from unittest.mock import patch

from oc_box import factory_client

try:
    from tui_factory_support import (
        AVAILABLE,
        GENERATION,
        GOAL,
        IMPLEMENTATION,
        NEW_RUN,
        OTHER,
        RUN,
        WORKSPACE,
        FactoryDashboardCase,
        _Factory,
        _WorkflowFactory,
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
        RUN,
        WORKSPACE,
        FactoryDashboardCase,
        _Factory,
        _WorkflowFactory,
        _add_catalog,
        _implementation_coordinator,
    )

if AVAILABLE:
    from textual.widgets import Button, DataTable, Input, Select, Static, TextArea

    from oc_box import tui_factory


@unittest.skipUnless(AVAILABLE, "optional Textual/pyte dependencies are not installed")
class FactoryStartTests(FactoryDashboardCase):
    async def test_start_selects_the_exact_admitted_run_after_refresh(self):
        api = _Factory("start_review", "pause_queue")
        api.start_reply = {"run_id": NEW_RUN}
        async with self.dashboard(api) as (app, pilot, _):
            await pilot.press("8")
            panel = app.query_one(tui_factory.FactoryPanel)
            table = panel.query_one(DataTable)

            async def submit_start():
                await pilot.click("#factory-start_review")
                app.screen.query_one("#factory-base", Input).value = "main"
                app.screen.query_one("#factory-head", Input).value = "feature"
                await pilot.click("#factory-form-submit")
                await self.settle(app, pilot)

            await submit_start()
            self.assertEqual(panel._current_run()["id"], RUN)
            # The newly started run is neither the first row nor the only new row.
            unrelated = "F-" + "3" * 16
            api.view["runs"] = [
                {"id": unrelated, "workflow": "diff-review"},
                *api.view["runs"],
                {"id": NEW_RUN, "workflow": "diff-review"},
            ]
            panel.refresh_snapshot()
            await self.settle(app, pilot)
            self.assertEqual(panel._current_run()["id"], NEW_RUN)

            table.move_cursor(row=1)
            api.start_reply = {"run_id": NEW_RUN.lower()}
            await submit_start()
            self.assertEqual(panel._current_run()["id"], RUN)

            # Another action's reply cannot change the highlighted run.
            with patch.object(api, "call", return_value={"run_id": NEW_RUN}):
                await pilot.click("#factory-pause_queue")
                await self.settle(app, pilot)
            self.assertEqual(panel._current_run()["id"], RUN)

    async def test_advertised_workflow_mints_one_key_per_explicit_approval(self):
        api = _WorkflowFactory()
        # A coordinator does not need to advertise the legacy action as well.
        api.view["capabilities"].remove("start_review")
        async with self.dashboard(api) as (app, pilot, root):
            await pilot.press("8")
            panel = app.query_one(tui_factory.FactoryPanel)
            await pilot.click("#factory-start_review")
            await pilot.press("escape")
            self.assertFalse(api.keys)
            self.assertFalse(api.starts)

            await self.approve_review(app, pilot)
            self.assertEqual(len(api.keys), 1)
            self.assertTrue(api.keys[0].startswith(GENERATION + "."))
            self.assertEqual(len(api.starts), 1)
            self.assertEqual(
                api.starts[0][:4],
                (
                    WORKSPACE,
                    GENERATION,
                    root,
                    {
                        "base": "main",
                        "head": "feature",
                        "coder": "sample/one",
                        "reviewer": "sample/two#low",
                        "source": "textual",
                        "request_key": api.keys[0],
                    },
                ),
            )
            self.assertNotEqual(api.starts[0][4], threading.get_ident())
            self.assertEqual(panel._current_run()["id"], NEW_RUN)
            self.assertFalse(panel.query_one("#factory-verify_review", Button).display)

            await self.approve_review(app, pilot)
            self.assertEqual(len(api.keys), 2)
            self.assertNotEqual(*api.keys)
            self.assertEqual(len(api.starts), 2)
            self.assertEqual(panel._current_run()["id"], api.receipts[api.keys[-1]][1])
            self.assertEqual(api.calls, [])

    async def test_implementation_start_is_explicit_bounded_and_off_loop(self):
        api = _implementation_coordinator()
        submitted = []

        def start(workspace, **payload):
            submitted.append((workspace, payload, threading.get_ident()))
            api.view["runs"].append(
                {"id": NEW_RUN, "workflow": "python-implementation"}
            )
            return {"run_id": NEW_RUN}

        async with self.dashboard(api, size=(80, 24)) as (app, pilot, root):
            await pilot.press("8")
            panel = app.query_one(tui_factory.FactoryPanel)
            with patch.object(
                api, "start_implementation_workflow", side_effect=start, create=True
            ):
                goal = await self.open_implementation(app, pilot)
                goal.text = "é" * 513
                await pilot.click("#factory-form-submit")
                status = app.screen.query_one("#factory-form-status", Static)
                submit = app.screen.query_one("#factory-form-submit", Button)
                self.assertIn("1024 UTF-8 bytes", str(status.content))
                self.assertEqual(api.keys, [])
                self.assertEqual(submitted, [])

                goal.load_text("")
                goal.focus()
                await pilot.press("a", "enter", "b")
                self.assertEqual(goal.text, "a\nb")
                goal.load_text(GOAL)
                self.assertIsNone(goal._replace_via_keyboard("é" * 513, (0, 0), (0, 0)))
                self.assertEqual(goal.text, GOAL)
                image = app.screen.query_one("#factory-implementation-image", Input)
                image.value = "example/python:latest"
                submit.focus()
                # Textual ignores a new press while its previous press animation is active.
                await pilot.pause(submit.active_effect_duration)
                await pilot.press("enter")
                self.assertIn("local image content ID", str(status.content))
                self.assertEqual(submitted, [])
                image.value = IMPLEMENTATION["image"]
                reviewer = app.screen.query_one(
                    "#factory-implementation-reviewer", Input
                )
                reviewer.value = "not a model"
                await pilot.pause(submit.active_effect_duration)
                await pilot.press("enter")
                self.assertIn("valid model", str(status.content))
                self.assertEqual(submitted, [])
                reviewer.value = IMPLEMENTATION["implementer"] + "#variant"

                await pilot.pause(submit.active_effect_duration)
                await pilot.press("enter")
                await self.settle(app, pilot)
            self.assertEqual(goal.text, "")
            self.assertEqual(len(api.keys), 1)
            self.assertTrue(api.keys[0].startswith(GENERATION + "."))
            self.assertEqual(len(submitted), 1)
            workspace, approved, worker = submitted[0]
            self.assertEqual(workspace, WORKSPACE)
            self.assertNotEqual(worker, threading.get_ident())
            self.assertEqual(
                approved,
                {
                    **IMPLEMENTATION,
                    "reviewer": "sample/write#variant",
                    "goal": GOAL,
                    "source": "textual",
                    "state_root": root,
                    "request_key": api.keys[0],
                    "expected_generation": GENERATION,
                },
            )
            self.assertEqual(panel._current_run()["id"], NEW_RUN)
            self.assertEqual(api.calls, [])
            self.assertFalse(panel.query_one("#factory-verify_review", Button).display)
            self.assertNotIn(GOAL, str(app.query_one("#notice", Static).content))

    async def test_unconfirmed_implementation_does_not_store_or_retry_the_goal(self):
        api = _implementation_coordinator()
        async with self.dashboard(api) as (app, pilot, _):
            await pilot.press("8")
            panel = app.query_one(tui_factory.FactoryPanel)
            sent = []

            def lost(workspace, **payload):
                sent.append((workspace, payload["request_key"]))
                raise api.FactoryError("unverified")

            with patch.object(
                api, "start_implementation_workflow", side_effect=lost, create=True
            ):
                goal = await self.open_implementation(app, pilot)
                goal.text = GOAL
                api.view["generation"] = "e" * 32
                panel.refresh_snapshot()
                await self.settle(app, pilot)
                self.assertEqual(goal.text, "")
                self.assertEqual(sent, [])
                self.assertEqual(api.keys, [])

                goal = await self.open_implementation(app, pilot)
                goal.text = GOAL
                await pilot.click("#factory-form-submit")
                await self.settle(app, pilot)
                self.assertEqual(goal.text, "")
                self.assertEqual(sent, [(WORKSPACE, api.keys[0])])
                self.assertTrue(api.keys[0].startswith("e" * 32 + "."))
                self.assertEqual(panel._pending_reviews, {})
                self.assertFalse(
                    panel.query_one("#factory-verify_review", Button).display
                )
                notice = str(app.query_one("#notice", Static).content)
                self.assertIn("Check the run list before starting again", notice)
                self.assertNotIn(GOAL, notice)
                self.assertEqual(panel._current_run()["id"], RUN)
                panel.refresh_snapshot()
                await self.settle(app, pilot)
                self.assertEqual(sent, [(WORKSPACE, api.keys[0])])
                self.assertEqual(len(api.keys), 1)

                api.view["workflows"][-1]["version"] = 2
                panel.refresh_snapshot()
                await self.settle(app, pilot)
                self.assertFalse(
                    panel.query_one("#factory-start_implementation", Button).display
                )
                self.assertTrue(
                    panel.query_one("#factory-start_review", Button).display
                )

    async def test_catalog_review_allows_one_model_and_keeps_exact_receipt_inputs(self):
        api = _implementation_coordinator()
        api.view["capabilities"].append("model_catalog")
        api.view["workflows"][0]["models"] = {}
        api.lose_after_admission = True
        reads = []

        def read_models(box, path, data, *, expected_generation):
            reads.append((box, path, data, expected_generation, threading.get_ident()))
            return {
                "workspace_id": WORKSPACE,
                "generation": expected_generation,
                "models": [
                    {
                        "model": "local/single",
                        "label": "[bold]Model[/bold]",
                        "variants": ["low"],
                    }
                ],
            }

        async with self.dashboard(api, size=(80, 24)) as (app, pilot, root):
            with patch.object(api, "read_models", side_effect=read_models, create=True):
                await pilot.press("8")
                self.assertEqual(reads, [])
                await pilot.click("#factory-start_review")
                await self.settle(app, pilot)
                screen = app.screen
                self.assertEqual(
                    reads[0][:-1],
                    (
                        app.backend.box,
                        root / "workspace.json",
                        {"id": WORKSPACE},
                        GENERATION,
                    ),
                )
                self.assertNotEqual(reads[0][-1], threading.get_ident())
                default = screen.query_one("#factory-model-default", Select)
                submit = screen.query_one("#factory-form-submit", Button)
                self.assertIs(default.value, Select.NULL)
                self.assertTrue(submit.disabled)
                screen.query_one("#factory-base", Input).value = "main"
                screen.query_one("#factory-head", Input).value = "feature"
                default.focus()
                await pilot.press("enter", "down", "enter")
                self.assertEqual(default.value, "local/single")
                self.assertFalse(submit.disabled)
                submit.focus()
                await pilot.press("enter")
                await self.settle(app, pilot)
                self.assertEqual(api.starts[0][3]["coder"], "local/single")
                self.assertEqual(api.starts[0][3]["reviewer"], "local/single")
                self.assertTrue(app.query_one("#factory-verify_review", Button).display)
                await pilot.click("#factory-verify_review")
                await self.settle(app, pilot)
                self.assertEqual(api.starts[0][3], api.starts[1][3])
                self.assertEqual(len(api.keys), 1)
                self.assertEqual(len(reads), 1)
                self.assertEqual(
                    app.query_one(tui_factory.FactoryPanel)._current_run()["id"],
                    NEW_RUN,
                )

    async def test_catalog_implementation_uses_exact_overrides_and_preserves_input_while_loading(
        self,
    ):
        api = _implementation_coordinator()
        api.view["capabilities"].append("model_catalog")
        started = asyncio.Event()
        release = threading.Event()
        loop = asyncio.get_running_loop()
        sent = []

        def read_models(box, path, data, *, expected_generation):
            loop.call_soon_threadsafe(started.set)
            if not release.wait(timeout=10):
                raise TimeoutError
            return {
                "workspace_id": WORKSPACE,
                "generation": expected_generation,
                "models": [
                    {"model": "local/one", "label": "One", "variants": []},
                    {"model": "local/two", "label": "Two", "variants": []},
                    {"model": "bad#invalid", "label": "Invalid", "variants": []},
                ],
            }

        def start(workspace, **payload):
            sent.append((workspace, payload))
            api.view["runs"].append(
                {"workflow": "python-implementation", "id": NEW_RUN}
            )
            return {"run_id": NEW_RUN}

        async with self.dashboard(api, size=(80, 24)) as (app, pilot, _):
            with (
                patch.object(api, "read_models", side_effect=read_models, create=True),
                patch.object(
                    api, "start_implementation_workflow", side_effect=start, create=True
                ),
            ):
                await pilot.press("8")
                try:
                    await pilot.click("#factory-start_implementation")
                    await asyncio.wait_for(started.wait(), timeout=5)
                    screen = app.screen
                    for key in ("base", "path", "image"):
                        screen.query_one(
                            f"#factory-implementation-{key}", Input
                        ).value = IMPLEMENTATION[key]
                    goal = screen.query_one("#factory-implementation-goal", TextArea)
                    goal.text = GOAL
                    default = screen.query_one("#factory-model-default", Select)
                    submit = screen.query_one("#factory-form-submit", Button)
                    self.assertTrue(default.disabled)
                    self.assertTrue(submit.disabled)
                finally:
                    release.set()
                await self.settle(app, pilot)
                self.assertEqual(goal.text, GOAL)
                self.assertEqual(
                    screen.query_one("#factory-implementation-path", Input).value,
                    IMPLEMENTATION["path"],
                )
                self.assertFalse(default.disabled)
                self.assertTrue(submit.disabled)
                default.value = "local/one"
                screen.query_one("#factory-model-reviewer", Select).value = "local/two"
                await pilot.pause()
                self.assertFalse(submit.disabled)
                submit.focus()
                await pilot.press("enter")
                await self.settle(app, pilot)
                self.assertEqual(goal.text, "")
                self.assertEqual(len(sent), 1)
                workspace, payload = sent[0]
                self.assertEqual(workspace, WORKSPACE)
                self.assertEqual(
                    {
                        key: payload[key]
                        for key in ("implementer", "reviewer", "independent_reviewer")
                    },
                    {
                        "implementer": "local/one",
                        "reviewer": "local/two",
                        "independent_reviewer": "local/one",
                    },
                )
                self.assertEqual(payload["goal"], GOAL)

    async def test_catalog_expiry_and_foreign_catalog_cannot_enable_start(self):
        api = _implementation_coordinator()
        api.view["capabilities"].append("model_catalog")
        started = asyncio.Event()
        release = threading.Event()
        retired = asyncio.Event()
        loop = asyncio.get_running_loop()

        def held_catalog(box, path, data, *, expected_generation):
            loop.call_soon_threadsafe(started.set)
            if not release.wait(timeout=10):
                raise TimeoutError
            return {
                "workspace_id": WORKSPACE,
                "generation": expected_generation,
                "models": [{"model": "local/old", "label": "Old", "variants": []}],
            }

        async with self.dashboard(api) as (app, pilot, _):
            await pilot.press("8")
            panel = app.query_one(tui_factory.FactoryPanel)
            with patch.object(
                api, "read_models", side_effect=held_catalog, create=True
            ):
                try:
                    await pilot.click("#factory-start_review")
                    await asyncio.wait_for(started.wait(), timeout=5)
                    screen = app.screen
                    old_default = screen.query_one("#factory-model-default", Select)
                    expire = screen.expire

                    def track_expiry():
                        expire()
                        retired.set()

                    with patch.object(screen, "expire", side_effect=track_expiry):
                        api.view["generation"] = "e" * 32
                        panel.refresh_snapshot()
                        await asyncio.wait_for(retired.wait(), timeout=5)
                finally:
                    release.set()
                await self.settle(app, pilot)
                self.assertIsNot(app.screen, screen)
                self.assertTrue(old_default.disabled)
                self.assertIs(old_default.value, Select.NULL)
            picker = app.query_one("#workspace-picker", Select)
            picker.value = OTHER
            await self.settle(app, pilot)
            self.assert_factory_offline(app)
            picker.value = WORKSPACE
            await self.settle(app, pilot)
            foreign = {
                "workspace_id": OTHER,
                "generation": "e" * 32,
                "models": [{"model": "local/other", "label": "Other", "variants": []}],
            }
            with patch.object(api, "read_models", return_value=foreign, create=True):
                await pilot.click("#factory-start_implementation")
                await self.settle(app, pilot)
                self.assertTrue(
                    app.screen.query_one("#factory-model-default", Select).disabled
                )
                self.assertTrue(
                    app.screen.query_one("#factory-form-submit", Button).disabled
                )
                self.assertIn(
                    "unavailable",
                    str(
                        app.screen.query_one("#factory-catalog-status", Static).content
                    ),
                )
                await pilot.press("escape")
            self.assertEqual(api.keys, [])
            self.assertEqual(api.starts, [])

    async def test_lost_start_can_recover_exact_receipt_after_replacement(self):
        api = _WorkflowFactory()
        api.lose_after_admission = True
        async with self.dashboard(api) as (app, pilot, _):
            await pilot.press("8")
            panel = app.query_one(tui_factory.FactoryPanel)
            start = panel.query_one("#factory-start_review", Button)
            verify = panel.query_one("#factory-verify_review", Button)
            status = panel.query_one("#factory-start-status", Static)
            await self.approve_review(app, pilot)
            stale = verify.request
            self.assertTrue(verify.display)
            self.assertTrue(start.disabled)
            self.assertIn("finishes the original submission", str(status.content))
            self.assertNotIn(api.keys[0], str(status.content))
            self.assertEqual(panel._current_run()["id"], RUN)
            self.assertEqual(len(api.starts), 1)

            # A coordinator without the workflow capability cannot verify or
            # silently submit a legacy review in place of the pending request.
            api.view["capabilities"].remove("start_workflow")
            panel.refresh_snapshot()
            await self.settle(app, pilot)
            self.assertFalse(verify.display)
            self.assertTrue(start.disabled)
            self.assertFalse(panel._can_dispatch(stale))

            view = api.view
            api.view = None
            panel.refresh_snapshot()
            await self.settle(app, pilot)
            self.assert_factory_offline(app)
            self.assertFalse(status.display)
            picker = app.query_one("#workspace-picker", Select)
            picker.value = OTHER
            await self.settle(app, pilot)
            self.assertEqual(app.selected, OTHER)
            self.assertFalse(panel._can_dispatch(stale))
            self.assertEqual(len(api.starts), 1)

            replacement = "e" * 32
            api.view = view
            view["generation"] = replacement
            view["capabilities"].append("start_workflow")
            view["workflows"][0]["models"]["reviewer"] = "sample/replacement"
            view["runs"].append({"id": "F-" + "7" * 16, "workflow": "diff-review"})
            picker.value = WORKSPACE
            await self.settle(app, pilot)
            self.assertTrue(verify.display)
            self.assertIn("only look up the retained receipt", str(status.content))
            self.assertFalse(panel._can_dispatch(stale))
            self.assertEqual(len(api.starts), 1)

            await pilot.click("#factory-verify_review")
            await self.settle(app, pilot)
            self.assertEqual(
                [start[1] for start in api.starts], [GENERATION, replacement]
            )
            self.assertEqual([start[0] for start in api.starts], [WORKSPACE, WORKSPACE])
            self.assertEqual(api.starts[0][3], api.starts[1][3])
            self.assertEqual(len(api.keys), 1)
            self.assertEqual(len(api.receipts), 1)
            self.assertEqual(panel._current_run()["id"], NEW_RUN)
            self.assertFalse(verify.display)
            self.assertFalse(start.disabled)
            self.assertEqual(api.calls, [])

    async def test_verify_missing_receipt_cannot_start_work_after_owner_change(self):
        for owner_changed in (False, True):
            with self.subTest(owner_changed=owner_changed):
                api = _WorkflowFactory()
                api.lose_before_admission = True
                async with self.dashboard(api) as (app, pilot, _):
                    await pilot.press("8")
                    panel = app.query_one(tui_factory.FactoryPanel)
                    verify = panel.query_one("#factory-verify_review", Button)
                    await self.approve_review(app, pilot)
                    self.assertTrue(verify.display)
                    self.assertFalse(api.receipts)
                    api.lose_before_admission = False
                    if owner_changed:
                        api.view["generation"] = "e" * 32
                        panel.refresh_snapshot()
                        await self.settle(app, pilot)
                    self.assertEqual(len(api.starts), 1)

                    with patch.object(app, "_message") as message:
                        await pilot.click("#factory-verify_review")
                        await self.settle(app, pilot)
                    self.assertEqual(len(api.starts), 2)
                    self.assertEqual(api.starts[0][3], api.starts[1][3])
                    self.assertEqual(len(api.keys), 1)
                    self.assertFalse(verify.display)
                    if owner_changed:
                        self.assertFalse(api.receipts)
                        self.assertEqual(panel._current_run()["id"], RUN)
                        self.assertIn(
                            "receipt is no longer available", message.call_args.args[0]
                        )
                    else:
                        self.assertEqual(len(api.receipts), 1)
                        self.assertEqual(panel._current_run()["id"], NEW_RUN)
                    self.assertEqual(api.calls, [])

    async def test_a_refused_verify_keeps_the_receipt_and_says_why(self):
        api = _WorkflowFactory()
        api.lose_before_admission = True
        async with self.dashboard(api) as (app, pilot, _):
            await pilot.press("8")
            panel = app.query_one(tui_factory.FactoryPanel)
            await self.approve_review(app, pilot)

            def refuse(*args, **kwargs):
                raise api.FactoryError("owner-gone")

            api.start_review_workflow = refuse
            with patch.object(app, "_message") as message:
                await pilot.click("#factory-verify_review")
                await self.settle(app, pilot)
            self.assertEqual(
                message.call_args.args[0], factory_client.ERRORS["owner-gone"]
            )
            self.assertTrue(panel.query_one("#factory-verify_review", Button).display)
            self.assertIn(WORKSPACE, panel._pending_reviews)

    async def test_catalog_review_preselects_only_listed_saved_models(self):
        catalog = ("local/one", ("local/two", ("low",)), "local/other")
        # Saved pair; then the default, coder and reviewer choices on opening.
        for name, saved, chosen in (
            ("both listed", ("local/one", "local/two#low"), (0, None, 1)),
            ("one shared", ("local/one", "local/one"), (0, None, None)),
            ("reviewer not listed", ("local/one", "gone/model"), (None, 0, None)),
            ("variant not listed", ("local/two#high", "local/one"), (None, None, 1)),
            ("nothing saved", (), (None, None, None)),
        ):
            with self.subTest(name):
                api = _implementation_coordinator()
                _add_catalog(api, *catalog)
                api.view["workflows"][0]["models"] = dict(
                    zip(("coder", "reviewer"), saved)
                )
                async with self.dashboard(api) as (app, pilot, _):
                    await pilot.press("8")
                    await pilot.click("#factory-start_review")
                    await self.settle(app, pilot)
                    form = app.screen
                    selects = [
                        form.query_one(f"#factory-model-{key}", Select)
                        for key in ("default", "coder", "reviewer")
                    ]
                    self.assertEqual(
                        [select.value for select in selects],
                        [Select.NULL if i is None else saved[i] for i in chosen],
                    )
                    missing = str(
                        form.query_one("#factory-catalog-status", Static).content
                    )
                    self.assertEqual(
                        "not in the live list" in missing,
                        name in ("reviewer not listed", "variant not listed"),
                    )
                    form.query_one("#factory-base", Input).value = "main"
                    form.query_one("#factory-head", Input).value = "feature"
                    submit = form.query_one("#factory-form-submit", Button)
                    self.assertEqual(submit.disabled, chosen[0] is None)
                    if submit.disabled:
                        selects[0].value = "local/other"
                        await pilot.pause()
                    submit.press()
                    await self.wait_until(pilot, lambda: api.starts)
                    await self.settle(app, pilot)
                    expected = {
                        "both listed": saved,
                        "one shared": saved,
                        "reviewer not listed": ("local/one", "local/other"),
                        "variant not listed": ("local/other", "local/one"),
                        "nothing saved": ("local/other", "local/other"),
                    }[name]
                    approved = api.starts[0][3]
                    self.assertEqual(
                        (approved["coder"], approved["reviewer"]), expected
                    )


if __name__ == "__main__":
    unittest.main()

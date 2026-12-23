"""Synthetic Textual Pilot coverage for optional workspace Factory controls."""

import asyncio
from contextlib import asynccontextmanager
from copy import deepcopy
import importlib.util
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import factory_client

try:
    from tui_test_support import FastAsyncioTestCase
except ImportError:
    from tests.tui_test_support import FastAsyncioTestCase

from oc_box.tui import DemoBackend

AVAILABLE = all(importlib.util.find_spec(name) for name in ("textual", "pyte"))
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
    from oc_box.tui_app import DashboardApp


WORKSPACE = "a" * 32
OTHER = "c" * 32
GENERATION = "d" * 32
RUN = "F-" + "1" * 16
NEW_RUN = "F-" + "2" * 16
SESSION = "ses_" + "a" * 32
REVIEWER_SESSION = "ses_" + "b" * 32


class _Backend(DemoBackend):
    def __init__(self, root):
        self.root = root
        self.lookups = []
        self.box = SimpleNamespace(
            state_root=lambda: root, find_workspace=self.find_workspace
        )
        self.state = "running"
        self.started_at = None

    def find_workspace(self, *, workspace_id):
        self.lookups.append((workspace_id, threading.get_ident()))
        return self.root / "workspace.json", {"id": workspace_id}

    def collect(self, *, scan_storage=False):
        report = super().collect(scan_storage=scan_storage)
        first = report["workspaces"][0]
        first["state"] = self.state
        if self.started_at is not None:
            first["started_at"] = self.started_at
        report["workspaces"].append(
            dict(
                first,
                workspace_id=OTHER,
                project="/home/demo/projects/other",
                state="running",
            )
        )
        return report


class _Factory:
    class FactoryError(Exception):
        def __init__(self, code="unavailable"):
            self.code = code

    def __init__(self, *capabilities):
        self.calls = []
        self.findings_calls = []
        self.findings = {}
        self.start_reply = {"run_id": RUN}
        self.view = {
            "workspace_id": WORKSPACE,
            "generation": GENERATION,
            "ready": True,
            "paused": False,
            "capabilities": list(capabilities),
            "workflows": [
                {
                    "id": "diff-review",
                    "label": "Two-model diff review",
                    "models": {"coder": "sample/one", "reviewer": "sample/two#low"},
                }
            ],
            "runs": [
                {
                    "id": RUN,
                    "workflow": "diff-review",
                    "label": "Two-model diff review",
                    "state": "running",
                    "base": "main",
                    "head": "feature",
                    "steps": [
                        {
                            "id": "coder",
                            "label": "Implementation reviewer",
                            "model": "sample/one",
                            "state": "running",
                            "activity": "Reviewing the pinned diff",
                            "session_id": SESSION,
                            "output": "private output fixture",
                        },
                        {"id": "reviewer", "session_id": "bad\x1b[31midentifier"},
                    ],
                }
            ],
        }

    def snapshot(self, workspace, *, state_root):
        return deepcopy(self.view) if workspace == WORKSPACE else None

    def call(self, workspace, action, payload, *, state_root, expected_generation):
        self.calls.append(
            (
                workspace,
                action,
                payload,
                state_root,
                threading.get_ident(),
                expected_generation,
            )
        )
        if expected_generation != self.view.get("generation"):
            raise self.FactoryError
        if action == "start_review":
            review = next(
                flow for flow in self.view["workflows"] if flow["id"] == "diff-review"
            )
            if any(
                payload.get(role) != model for role, model in review["models"].items()
            ):
                raise self.FactoryError("models-changed")
            return self.start_reply
        if action in ("pause_queue", "resume_queue"):
            self.view["paused"] = action == "pause_queue"
        if action == "cancel_run":
            self.view["runs"][0]["cancel_requested"] = True
        return {}

    def read_findings(self, box, path, data, run_id, role, *, expected_generation):
        self.findings_calls.append(
            (box, path, data, run_id, role, expected_generation, threading.get_ident())
        )
        if expected_generation != self.view.get("generation"):
            raise self.FactoryError()
        return deepcopy(self.findings[role])

    def complete_step(self, role):
        session, model = (
            (SESSION, "sample/one")
            if role == "coder"
            else (REVIEWER_SESSION, "sample/two#low")
        )
        steps = self.view["runs"][0]["steps"]
        step = next(step for step in steps if step["id"] == role)
        step.update(state="complete", model=model, session_id=session)
        self.findings[role] = {
            "run_id": RUN,
            "role": role,
            "session_id": session,
            "model": model,
            "text": f"{role} private finding",
            "truncated": False,
        }


class _WorkflowFactory(_Factory):
    def __init__(self):
        super().__init__("start_review", "start_workflow")
        self.keys = []
        self.starts = []
        self.receipts = {}
        self.lose_before_admission = False
        self.lose_after_admission = False

    def new_review_request_key(self, generation):
        key = factory_client.new_review_request_key(generation)
        self.keys.append(key)
        return key

    def start_review_workflow(
        self, workspace, *, expected_generation, state_root, **approved
    ):
        self.starts.append(
            (
                workspace,
                expected_generation,
                state_root,
                approved,
                threading.get_ident(),
            )
        )
        if workspace != WORKSPACE or expected_generation != self.view["generation"]:
            raise self.FactoryError("unavailable")
        key = approved["request_key"]
        receipt = self.receipts.get(key)
        if receipt is not None:
            original, run_id = receipt
            if approved != original:
                raise self.FactoryError("request-conflict")
            return {"run_id": run_id}
        if key.partition(".")[0] != expected_generation:
            raise self.FactoryError("receipt-expired")
        if self.lose_before_admission:
            raise self.FactoryError("unverified")
        run_id = NEW_RUN if not self.receipts else f"F-{len(self.receipts):016x}"
        self.receipts[key] = (approved, run_id)
        self.view["runs"].append({"id": run_id, "workflow": "diff-review"})
        if self.lose_after_admission:
            raise self.FactoryError("unverified")
        return {"run_id": run_id}


IMPLEMENTATION = {
    "base": "a" * 40,
    "path": "pkg/example.py",
    "image": "sha256:" + "b" * 64,
    "implementer": "sample/write",
    "reviewer": "sample/correctness",
    "independent_reviewer": "sample/regression#low",
}
GOAL = "Synthetic private implementation goal.\nKeep the public API stable."


def _implementation_coordinator():
    api = _WorkflowFactory()
    api.view["capabilities"].extend(
        ("finding_target", "inspect_edit", "approve_edit", "reconcile_run")
    )
    api.view["workflows"].append(
        {
            "id": "python-implementation",
            "version": 1,
            "label": "Python implementation",
            "models": {},
            "model_roles": ["implementer", "reviewer", "independent_reviewer"],
        }
    )
    return api


def _add_catalog(api, *models):
    """Advertise a synthetic live catalog; entries are refs or (ref, variants)."""
    rows = [
        {"model": model, "label": model, "variants": []}
        if isinstance(model, str)
        else {"model": model[0], "label": model[0], "variants": list(model[1])}
        for model in models or ("local/one",)
    ]
    api.view["capabilities"].append("model_catalog")
    api.read_models = lambda box, path, data, *, expected_generation: {
        "workspace_id": WORKSPACE,
        "generation": expected_generation,
        "models": deepcopy(rows),
    }


@unittest.skipUnless(AVAILABLE, "optional Textual/pyte dependencies are not installed")
class DashboardFactoryTests(FastAsyncioTestCase):
    async def settle(self, app, pilot):
        await app.workers.wait_for_complete()
        await pilot.pause()
        # A report or action can enqueue a Factory snapshot while finishing.
        await app.workers.wait_for_complete()
        await pilot.pause()

    async def wait_until(self, pilot, done):
        # Poll for the effect of a timer or dismissal callback, within a bound.
        for _ in range(200):
            if done():
                return
            await pilot.pause(0.05)

    async def approve_review(self, app, pilot):
        await pilot.click("#factory-start_review")
        app.screen.query_one("#factory-base", Input).value = "main"
        app.screen.query_one("#factory-head", Input).value = "feature"
        await pilot.click("#factory-form-submit")
        await self.settle(app, pilot)

    async def open_implementation(self, app, pilot):
        await pilot.click("#factory-start_implementation")
        for key, value in IMPLEMENTATION.items():
            app.screen.query_one(f"#factory-implementation-{key}", Input).value = value
        return app.screen.query_one("#factory-implementation-goal", TextArea)

    @asynccontextmanager
    async def dashboard(self, api, *, read_only=False, size=(120, 40)):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            backend = _Backend(root)
            app = DashboardApp(backend, read_only=read_only)
            with patch.object(
                tui_factory,
                "_client",
                return_value=api,
                side_effect=ImportError if api is None else None,
            ):
                async with app.run_test(size=size) as pilot:
                    app._poll_timer.pause()
                    await self.settle(app, pilot)
                    yield app, pilot, root

    def assert_factory_offline(self, app):
        self.assertEqual(app.query_one(TabbedContent).active, "factory")
        self.assertTrue(app.query_one("#nav-factory", Button).display)
        self.assertIn("offline", str(app.query_one("#factory-summary", Static).content))
        runs = app.query_one("#factory-runs", DataTable)
        self.assertEqual(runs.row_count, 0)
        self.assertFalse(runs.display)
        self.assertFalse(app.query_one("#factory-actions").display)
        self.assertFalse(app.query_one("#factory-findings").display)
        self.assertFalse(app.query_one("#factory-workflows").display)
        self.assertFalse(app.query_one("#factory-details-scroll").display)
        self.assertFalse(app.query_one("#factory-run-details").display)
        self.assertNotIn(
            SESSION, str(app.query_one("#factory-run-details", Static).content)
        )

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

    async def test_every_action_and_findings_button_fits_inside_the_pane(self):
        # The stacked fallback applies when Textual changes what wrapping uses.
        self.assertTrue(tui_factory._CAN_WRAP)
        for size, wrap in (
            ((120, 40), True),
            ((80, 24), True),
            ((60, 20), True),
            ((80, 24), False),
        ):
            with self.subTest(size=size, wrap=wrap), patch.object(
                tui_factory, "_CAN_WRAP", wrap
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

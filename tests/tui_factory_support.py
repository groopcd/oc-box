"""Shared fixtures for the Textual Factory section tests."""

from contextlib import asynccontextmanager
from copy import deepcopy
import importlib.util
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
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


class FactoryDashboardCase(FastAsyncioTestCase):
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

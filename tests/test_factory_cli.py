"""Factory host command dispatch: what runs before, and instead of, a request."""

import contextlib
import io
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from oc_box import factory_client, factory_service, oc_box as box


WORKSPACE = "a" * 32
RUN = "F-" + "b" * 16


class FactoryCliTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.state = Path("/example/state")
        stack.enter_context(patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}))
        self.find_workspace = stack.enter_context(
            patch.object(
                box,
                "find_workspace",
                return_value=(Path("workspace.json"), {"id": WORKSPACE}),
            )
        )
        stack.enter_context(patch.object(box, "state_root", return_value=self.state))
        stack.enter_context(
            patch.object(box, "check_backend", side_effect=AssertionError("backend"))
        )
        self.orch = stack.enter_context(
            patch.object(
                factory_client,
                "orch",
                side_effect=factory_client.FactoryError("unavailable"),
            )
        )
        self.serve = stack.enter_context(patch.object(factory_service, "serve"))

    def shown(self, *arguments):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(box.main(["factory", *arguments]), 0)
        return output.getvalue()

    def test_status_is_passive_and_unavailable_has_fixed_json_shape(self):
        shown = self.shown("status", "--workspace", WORKSPACE, "--json")
        self.assertEqual(
            json.loads(shown),
            {"workspace_id": WORKSPACE, "ready": False, "orchestrator_runs": []},
        )
        said = self.shown("status")
        self.assertIn("Factory is not running", said)
        self.assertIn("factory runs", said)
        # One that is there but does not answer is not called stopped.
        self.orch.side_effect = factory_client.FactoryError("unverified")
        self.assertIn("did not answer", self.shown("status"))
        self.find_workspace.assert_any_call(None, WORKSPACE)
        self.orch.assert_called_with(WORKSPACE, "orch_snapshot", state_root=self.state)
        self.serve.assert_not_called()

    def test_status_of_a_coordinator_without_the_orchestrator_says_so(self):
        self.orch.side_effect = factory_client.FactoryError("orch-unsupported")
        with self.assertRaises(box.BoxError) as refused:
            box.main(["factory", "status"])
        self.assertEqual(
            str(refused.exception), factory_client.ERRORS["orch-unsupported"]
        )

    def test_serve_runs_the_coordinator_and_only_a_window_run_one_prints(self):
        for arguments, detached in ((("serve",), False), (("serve", "--detached"), True)):
            with self.subTest(detached=detached):
                self.serve.reset_mock()
                shown = self.shown(*arguments)
                self.serve.assert_called_once_with(
                    box,
                    Path("workspace.json"),
                    {"id": WORKSPACE},
                    detached=detached,
                )
                self.assertEqual("foreground" in shown, not detached)

    def test_help_names_the_run_commands_and_the_launch_option(self):
        for arguments, expected in (
            (["factory", "--help"], ("goal", "approve-plan", "clear-finished")),
            (["start", "--help"], ("only on the launch that starts the workspace",)),
        ):
            with self.subTest(arguments=arguments):
                output = io.StringIO()
                with (
                    patch.dict(os.environ, {"COLUMNS": "100"}),
                    contextlib.redirect_stdout(output),
                    self.assertRaises(SystemExit) as result,
                ):
                    box.main(arguments)
                self.assertEqual(result.exception.code, 0)
                shown = " ".join(output.getvalue().split())
                for phrase in expected:
                    self.assertIn(phrase, shown)
        with self.assertRaisesRegex(
            box.BoxError, "only on the launch that starts the workspace"
        ):
            box.main(["reset", "--factory"])
        self.find_workspace.assert_not_called()

    def test_refusals_happen_before_selecting_a_workspace(self):
        with self.assertRaisesRegex(box.BoxError, "run ID"):
            box.main(["factory", "show", "invalid"])
        with (
            patch.dict(os.environ, {"OC_BOX_CONTAINER": "1"}),
            self.assertRaisesRegex(box.BoxError, "host terminal"),
        ):
            box.main(["factory", "show", RUN])
        with (
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as unknown,
        ):
            box.main(["factory", "start-review"])
        self.assertEqual(unknown.exception.code, 2)
        self.find_workspace.assert_not_called()
        self.orch.assert_not_called()


if __name__ == "__main__":
    unittest.main()

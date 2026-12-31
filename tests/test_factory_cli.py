"""Factory host command dispatch: what runs before, and instead of, a request."""

import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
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
        self.assertIn("once the workspace is open ('oc-box start')", said)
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
        for arguments, detached in (
            (("serve",), False),
            (("serve", "--detached"), True),
        ):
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


class RequiredChecksCliTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        registration = root / "reg" / WORKSPACE / "workspace.json"
        registration.parent.mkdir(parents=True, mode=0o700)
        self.folder = registration.parent / "factory"
        self.saved = self.folder / "required-checks.json"
        stack.enter_context(patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}))
        stack.enter_context(
            patch.object(
                box,
                "find_workspace",
                return_value=(registration, {"id": WORKSPACE}),
            )
        )
        stack.enter_context(patch.object(box, "state_root", return_value=root / "s"))
        self.orch = stack.enter_context(
            patch.object(
                factory_client,
                "orch",
                side_effect=factory_client.FactoryError("unavailable"),
            )
        )
        self.snapshot = stack.enter_context(
            patch.object(factory_client, "snapshot", return_value=None)
        )

    def shown(self, *arguments):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(box.main(["factory", "checks", *arguments]), 0)
        return output.getvalue()

    def refused(self, *arguments, say):
        with self.assertRaisesRegex(box.BoxError, say):
            self.shown(*arguments)

    def names(self):
        return [c["name"] for c in json.loads(self.saved.read_text())["checks"]]

    def test_checks_are_listed_added_replaced_and_removed(self):
        self.assertIn("No required checks", self.shown())
        self.assertFalse(self.folder.exists())  # looking creates nothing
        shown = self.shown(
            "--add", "unit", "--protect", "tests/*", "--",
            "python", "-m", "unittest", "--", "-v",
        )  # fmt: skip
        self.assertIn("unit: python -m unittest -- -v", shown)
        self.assertIn("protects: tests/*", shown)
        self.assertEqual(self.saved.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.folder.stat().st_mode & 0o777, 0o700)
        self.shown("--add", "lint", "--", "sh", "-c", "ruff check")
        self.shown("--add", "unit", "--", "make", "test")
        self.assertEqual(self.names(), ["unit", "lint"])  # order as added
        self.assertEqual(
            json.loads(self.saved.read_text())["checks"][0],
            {"name": "unit", "argv": ["make", "test"], "protect": []},
        )
        self.shown("--add", "c", "--", "true")
        self.shown("--add", "d", "--", "true")
        self.refused("--add", "e", "--", "true", say="at most 4")
        self.shown("--remove", "unit")
        self.refused("--remove", "unit", say="No required check is named 'unit'")
        self.assertEqual(self.names(), ["lint", "c", "d"])

    def test_a_check_is_saved_only_as_it_can_be_shown(self):
        for arguments in (
            ("--add", "a\u200bb", "--", "true"),
            ("--add", "x" * 33, "--", "true"),
            ("--add", "a", "--", "x" * 201),
            ("--add", "a", "--", "echo", "\u202egnp"),
            ("--add", "a", "--"),
            ("--add", "a", "--", ""),
            ("--add", "a", "--", *["x"] * 17),
            ("--add", "a", "--protect", "x", "--protect", "x", "--", "true"),
            ("--add", "a", *("--protect", "x") * 1, "--protect", "", "--", "true"),
        ):
            with self.subTest(arguments=arguments):
                self.refused(*arguments, say="A check needs a name")
        for arguments in (("--", "true"), ("--protect", "x")):
            self.refused(*arguments, say="go with --add")
        self.assertFalse(self.saved.exists())

    def test_damaged_and_linked_files_are_refused(self):
        said = "required checks cannot be read"
        self.folder.mkdir(mode=0o700)
        good = '{"version":1,"checks":[{"name":"a","argv":["true"],"protect":[]}]}'
        for content, mode in (
            (good[:-1], 0o600),
            (good.replace('"version":1', '"version":2'), 0o600),
            (
                good.replace("]}]}", ']},{"name":"a","argv":["x"],"protect":[]}]}'),
                0o600,
            ),
            (good.replace('"protect":[]', '"protect":[""]'), 0o600),
            (good, 0o644),
        ):
            with self.subTest(content=content, mode=mode):
                self.saved.write_text(content)
                self.saved.chmod(mode)
                self.refused(say=said)
                self.refused("--add", "b", "--", "true", say=said)
                self.assertEqual(self.saved.read_text(), content)
        self.saved.unlink()
        target = self.folder / "target"
        target.write_text(good)
        target.chmod(0o600)
        self.saved.symlink_to(target)
        self.refused(say=said)

    def test_an_older_coordinator_refuses_add(self):
        add = ("--add", "unit", "--", "true")
        self.orch.side_effect = None  # one runs
        for view in (None, {"capabilities": ["orchestrate"]}):
            self.snapshot.return_value = view
            self.refused(*add, say="cannot say that it enforces required checks")
        self.orch.side_effect = factory_client.FactoryError("unverified")
        self.refused(*add, say="cannot say that it enforces required checks")
        self.assertFalse(self.saved.exists())
        self.orch.side_effect = None
        self.snapshot.return_value = {"capabilities": ["required-checks"]}
        self.assertIn("unit: true", self.shown(*add))


if __name__ == "__main__":
    unittest.main()

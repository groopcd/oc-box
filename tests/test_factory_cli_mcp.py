"""Factory host dispatch and native MCP authority boundaries."""

import contextlib
import io
import json
import os
from pathlib import Path
import pty
import select
import socket
import subprocess
import sys
import termios
import unittest
from unittest.mock import Mock, patch

from oc_box import (
    factory_client,
    factory_edit,
    factory_mcp,
    factory_service,
    oc_box as box,
)


WORKSPACE = "a" * 32
CALLER = "ses_native_caller"
RUN = "F-" + "b" * 16
OTHER_RUN = "F-" + "c" * 16
VERSION = "2.6.6"


def view(*runs):
    return {
        "workspace_id": WORKSPACE,
        "ready": True,
        "paused": False,
        "capabilities": ["start_review"],
        "workflows": [
            {
                "id": "diff-review",
                "label": "Two-role diff review",
                "models": {"coder": "fixture/one", "reviewer": "fixture/two#deep"},
            }
        ],
        "runs": list(runs),
    }


class FactoryCliTests(unittest.TestCase):
    def test_implementation_passes_a_bounded_stdin_goal_and_exact_image(self):
        path, data = Path("workspace.json"), {"id": WORKSPACE}
        generation = "c" * 32
        base, image = "a" * 40, "sha256:" + "1" * 64
        output = io.StringIO()
        with (
            patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}),
            patch.object(box, "find_workspace", return_value=(path, data)),
            patch.object(
                factory_client,
                "snapshot",
                return_value={
                    "generation": generation,
                    "workflows": [{"id": "python-implementation", "version": 1}],
                },
            ),
            patch.object(
                sys, "stdin", io.TextIOWrapper(io.BytesIO(b"Synthetic goal.\n"))
            ),
            patch.object(
                factory_client,
                "start_implementation_workflow",
                return_value={"run_id": RUN},
            ) as start,
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(
                box.main(
                    [
                        "factory",
                        "implement",
                        "--base",
                        base,
                        "--path",
                        "file.py",
                        "--image",
                        image,
                        "--model",
                        "fixture/one",
                        "--reviewer",
                        "fixture/two",
                    ]
                ),
                0,
            )
        start.assert_called_once()
        self.assertEqual(start.call_args.args, (WORKSPACE,))
        self.assertEqual(start.call_args.kwargs["image"], image)
        self.assertEqual(start.call_args.kwargs["goal"], "Synthetic goal.\n")
        self.assertEqual(start.call_args.kwargs["expected_generation"], generation)
        self.assertEqual(start.call_args.kwargs["implementer"], "fixture/one")
        self.assertEqual(start.call_args.kwargs["reviewer"], "fixture/two")
        self.assertEqual(start.call_args.kwargs["independent_reviewer"], "fixture/one")
        self.assertEqual(output.getvalue(), f"Factory implementation queued: {RUN}\n")

    def test_models_use_the_selected_workspace_catalog(self):
        path, data = Path("workspace.json"), {"id": WORKSPACE}
        generation = "c" * 32
        catalog = {
            "workspace_id": WORKSPACE,
            "generation": generation,
            "models": [
                {
                    "model": "fixture/one",
                    "label": "Synthetic model",
                    "variants": ["fast"],
                },
            ],
        }
        output = io.StringIO()
        with (
            patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}),
            patch.object(box, "find_workspace", return_value=(path, data)),
            patch.object(
                factory_client, "snapshot", return_value={"generation": generation}
            ),
            patch.object(factory_client, "read_models", return_value=catalog) as read,
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(box.main(["factory", "models", "--json"]), 0)
        read.assert_called_once_with(box, path, data, expected_generation=generation)
        self.assertEqual(json.loads(output.getvalue()), catalog)

    def test_status_is_passive_and_unavailable_has_fixed_json_shape(self):
        output = io.StringIO()
        state = Path("/example/state")
        with (
            patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}),
            patch.object(
                box,
                "find_workspace",
                return_value=(Path("workspace.json"), {"id": WORKSPACE}),
            ) as select_workspace,
            patch.object(box, "state_root", return_value=state),
            patch.object(box, "check_backend", side_effect=AssertionError("backend")),
            patch.object(factory_service, "serve", side_effect=AssertionError("serve")),
            patch.object(factory_client, "snapshot", return_value=None) as snapshot,
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(
                box.main(["factory", "status", "--workspace", WORKSPACE, "--json"]), 0
            )
        select_workspace.assert_called_once_with(None, WORKSPACE)
        snapshot.assert_called_once_with(WORKSPACE, state_root=state)
        self.assertEqual(
            json.loads(output.getvalue()),
            {
                "workspace_id": WORKSPACE,
                "ready": False,
                "paused": None,
                "capabilities": [],
                "workflows": [],
                "runs": [],
            },
        )

    def test_findings_use_the_selected_workspace_and_current_factory_generation(self):
        path, data = Path("workspace.json"), {"id": WORKSPACE}
        generation = "c" * 32
        output = io.StringIO()
        with (
            patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}),
            patch.object(box, "find_workspace", return_value=(path, data)),
            patch.object(
                factory_client, "snapshot", return_value={"generation": generation}
            ),
            patch.object(
                factory_client,
                "read_findings",
                return_value={"text": "Synthetic finding.", "truncated": False},
            ) as findings,
            patch.object(factory_service, "serve", side_effect=AssertionError("serve")),
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(
                box.main(["factory", "findings", RUN, "--role", "reviewer"]), 0
            )
        findings.assert_called_once_with(
            box, path, data, RUN, "reviewer", expected_generation=generation
        )
        self.assertEqual(output.getvalue(), "Synthetic finding.\n")

    def test_cli_writes_use_one_exact_coordinator_request(self):
        project, state = Path("example/project"), Path("example/state")
        cases = (
            (
                ["configure", "--coder", "p/a#small", "--reviewer", "p/b"],
                "configure_review",
                {"coder": "p/a#small", "reviewer": "p/b"},
            ),
            (
                [
                    "start-review",
                    "--base",
                    "main",
                    "--head",
                    "HEAD",
                    "--reviewer",
                    "p/b",
                ],
                "start_review",
                {"base": "main", "head": "HEAD", "reviewer": "p/b"},
            ),
            (["pause"], "pause_queue", {}),
            (["resume"], "resume_queue", {}),
            (["cancel", RUN], "cancel_run", {"run_id": RUN}),
            (["reconcile", RUN], "reconcile_run", {"run_id": RUN}),
        )
        for args, action, payload in cases:
            with (
                self.subTest(action=action),
                patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}),
                patch.object(
                    box,
                    "find_workspace",
                    return_value=(Path("workspace.json"), {"id": WORKSPACE}),
                ) as select_workspace,
                patch.object(box, "state_root", return_value=state),
                patch.object(
                    box, "check_backend", side_effect=AssertionError("backend")
                ),
                patch.object(
                    factory_client, "call", return_value={"run_id": RUN}
                ) as call,
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(
                    box.main(["factory", *args, "--project", str(project)]), 0
                )
                select_workspace.assert_called_once_with(project, None)
                call.assert_called_once_with(
                    WORKSPACE, action, payload, state_root=state
                )

    def test_bridge_requires_two_full_commits_to_approve_a_start(self):
        for revisions in (["--base", "HEAD"], ["--base", "a" * 40, "--head", "b" * 64]):
            with (
                self.subTest(revisions=revisions),
                patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}),
                patch.object(
                    box, "find_workspace", side_effect=AssertionError("selector")
                ),
                self.assertRaisesRegex(box.BoxError, "full commit IDs"),
            ):
                box.main(["factory", "bridge", "--session", CALLER, *revisions])


class FactoryEditCliTests(unittest.TestCase):
    base = "a" * 40
    path = "src/example.py"
    propose = ("propose-edit", "--base", base, "--path", path)
    candidate = factory_edit.build_candidate(
        base, path, "x = 1\n", json.dumps({"replacement": "x = 'café'\n"})
    )
    patch_text, digest = candidate.patch, candidate.digest
    image = "sha256:" + "a" * 64
    test_command = ("test-edit", RUN, "--digest", digest, "--image", image)
    proposal_states = (
        "awaiting_test",
        "test_queued",
        "testing",
        "test_failed",
        "awaiting_approval",
        "changes_requested",
        "approved",
    )

    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.state = Path("example/state")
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
        self.call = stack.enter_context(
            patch.object(factory_client, "call", return_value={"run_id": RUN})
        )

    @contextlib.contextmanager
    def streams(self, stdin=b""):
        output = io.BytesIO()
        errors = io.StringIO()
        with (
            patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin))),
            contextlib.redirect_stdout(
                io.TextIOWrapper(output, encoding="ascii", write_through=True)
            ),
            contextlib.redirect_stderr(errors),
        ):
            yield output, errors

    def inspection(self, state="awaiting_test"):
        return {
            "run_id": RUN,
            "base": self.base,
            "path": self.path,
            "digest": self.digest,
            "patch": self.patch_text,
            "state": state,
        }

    def test_retire_sends_only_the_run_id(self):
        self.call.return_value = {"run_id": RUN, "state": "retired"}
        with self.streams() as (output, _):
            self.assertEqual(box.main(["factory", "retire-edit", RUN]), 0)
            self.assertIn(b"retired", output.getvalue())
        self.call.assert_called_once_with(
            WORKSPACE, "retire_edit", {"run_id": RUN}, state_root=self.state
        )

    def test_propose_sends_the_bounded_utf8_goal_once_from_stdin(self):
        goal = "Guide\n" + "é" * 509
        with self.streams(goal.encode()) as (output, errors):
            self.assertEqual(
                box.main(
                    [
                        "factory",
                        *self.propose,
                        "--reviewer",
                        "p/b",
                        "--workspace",
                        WORKSPACE,
                    ]
                ),
                0,
            )
            self.assertEqual(
                output.getvalue(), f"Factory edit proposal queued: {RUN}\n".encode()
            )
            self.assertEqual(errors.getvalue(), "")
        self.find_workspace.assert_called_once_with(None, WORKSPACE)
        self.call.assert_called_once_with(
            WORKSPACE,
            "start_edit",
            {"base": self.base, "path": self.path, "goal": goal, "reviewer": "p/b"},
            state_root=self.state,
        )

    def test_propose_refuses_empty_oversize_or_invalid_utf8_goals(self):
        for case, raw in (
            ("empty", b" \t\n"),
            ("oversize", "é".encode() * 513),
            ("invalid UTF-8", b"private fixture\xff"),
            ("terminal controls", b"private fixture\x1b[2J"),
        ):
            with self.subTest(case=case), self.streams(raw) as (output, errors):
                with self.assertRaisesRegex(box.BoxError, "goal.*stdin") as caught:
                    box.main(["factory", *self.propose])
                self.assertNotIn("private fixture", str(caught.exception))
                self.assertEqual(output.getvalue(), b"")
                self.assertEqual(errors.getvalue(), "")
        self.call.assert_not_called()

    def test_goal_in_argv_is_rejected_without_echoing_it(self):
        with self.streams() as (output, errors):
            with self.assertRaises(SystemExit) as caught:
                box.main(["factory", *self.propose, "--goal", "private fixture"])
            self.assertEqual(caught.exception.code, 2)
            self.assertEqual(output.getvalue(), b"")
            self.assertIn("goal on stdin", errors.getvalue())
            self.assertNotIn("private fixture", errors.getvalue())
        self.find_workspace.assert_not_called()
        self.call.assert_not_called()

    def test_interactive_goal_is_hidden_and_terminal_is_restored(self):
        script = """\
import sys
from pathlib import Path
sys.path.insert(0, sys.argv.pop(1))
from oc_box import factory_client, oc_box as box
box.find_workspace = lambda *args: (Path('workspace.json'), {'id': 'a' * 32})
box.state_root = lambda: Path('example/state')
def call(workspace, action, payload, **kwargs):
    assert action == 'start_edit' and len(payload['goal'].encode()) == 1024
    return {'run_id': 'F-' + 'b' * 16}
factory_client.call = call
sys.exit(box.main(sys.argv[1:]))
"""
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        original = termios.tcgetattr(slave)
        with subprocess.Popen(
            [
                sys.executable,
                "-I",
                "-B",
                "-c",
                script,
                str(box.PACKAGE.parent),
                "factory",
                *self.propose,
            ],
            stdin=slave,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as process:
            try:
                ready, _, _ = select.select([process.stderr], [], [], 5)
                self.assertTrue(ready, "Factory did not prompt for the terminal goal")
                self.assertIn(b"input hidden", process.stderr.readline())
                self.assertFalse(termios.tcgetattr(slave)[3] & termios.ECHO)
                os.write(master, "é".encode() * 512 + b"\n")
                output, errors = process.communicate(timeout=5)
            finally:
                if process.poll() is None:
                    process.kill()
        self.assertEqual(process.returncode, 0, errors)
        self.assertEqual(output, f"Factory edit proposal queued: {RUN}\n".encode())
        self.assertEqual(errors, b"\n")
        self.assertEqual(termios.tcgetattr(slave), original)
        self.assertFalse(
            select.select([master], [], [], 0)[0], "terminal echoed goal bytes"
        )

    def test_inspect_writes_exact_utf8_patch_and_verified_metadata_to_separate_streams(
        self,
    ):
        for state in self.proposal_states:
            with self.subTest(state=state), self.streams() as (output, errors):
                self.call.reset_mock()
                self.call.return_value = self.inspection(state)
                self.assertEqual(box.main(["factory", "inspect-edit", RUN]), 0)
                self.assertEqual(output.getvalue(), self.patch_text.encode())
                self.assertEqual(
                    errors.getvalue(),
                    f"Factory proposal: {state}; SHA-256: {self.digest}\n",
                )
                self.call.assert_called_once_with(
                    WORKSPACE, "inspect_edit", {"run_id": RUN}, state_root=self.state
                )

    def test_inspect_rejects_malformed_or_mismatched_replies_before_output(self):
        for field, value in (
            ("run_id", OTHER_RUN),
            ("base", "HEAD"),
            ("base", "b" * 40),
            ("path", "../example.py"),
            ("path", "src/other.py"),
            ("digest", "0" * 64),
            ("patch", 42),
            ("patch", self.patch_text.rstrip("\n")),
            ("state", "running"),
            ("goal", "unexpected private reply text"),
        ):
            with self.subTest(field=field), self.streams() as (output, errors):
                self.call.return_value = {**self.inspection(), field: value}
                with self.assertRaisesRegex(box.BoxError, "could not verify"):
                    box.main(["factory", "inspect-edit", RUN])
                self.assertEqual(output.getvalue(), b"")
                self.assertEqual(errors.getvalue(), "")

    def test_test_edit_submits_the_exact_pinned_test_request_once(self):
        self.call.return_value = {"run_id": RUN, "state": "test_queued"}
        with self.streams() as (output, errors):
            self.assertEqual(
                box.main(["factory", *self.test_command, "--workspace", WORKSPACE]), 0
            )
            self.assertEqual(
                output.getvalue(), f"Factory edit tests queued: {RUN}\n".encode()
            )
            self.assertEqual(errors.getvalue(), "")
        self.find_workspace.assert_called_once_with(None, WORKSPACE)
        self.call.assert_called_once_with(
            WORKSPACE,
            "test_edit",
            {"run_id": RUN, "digest": self.digest, "image": self.image},
            state_root=self.state,
        )

    def test_test_edit_rejects_unverified_acknowledgment_without_output_or_retry(self):
        for fields in (
            {"run_id": OTHER_RUN},
            {"state": "testing"},
            {"patch": self.patch_text},
        ):
            with self.subTest(fields=fields.keys()), self.streams() as (output, errors):
                self.call.reset_mock()
                self.call.return_value = {
                    "run_id": RUN,
                    "state": "test_queued",
                    **fields,
                }
                with self.assertRaisesRegex(box.BoxError, "could not verify"):
                    box.main(["factory", *self.test_command])
                self.assertEqual(output.getvalue(), b"")
                self.assertEqual(errors.getvalue(), "")
                self.assertEqual(self.call.call_count, 1)

    def test_test_edit_refuses_unknown_inputs_without_echoing_arguments(self):
        for args in (
            ("--test-command", "private fixture"),
            ("--test-config", "private fixture"),
            ("--privileged",),
        ):
            with self.subTest(flag=args[0]), self.streams() as (output, errors):
                with self.assertRaises(SystemExit) as caught:
                    box.main(["factory", *self.test_command, *args])
                self.assertEqual(caught.exception.code, 2)
                self.assertEqual(output.getvalue(), b"")
                self.assertIn("fixed Python tests", errors.getvalue())
                self.assertNotIn(args[0], errors.getvalue())
                self.assertNotIn("private fixture", errors.getvalue())
        self.find_workspace.assert_not_called()
        self.call.assert_not_called()

    def test_approval_submits_only_the_run_id_and_explicit_digest(self):
        self.call.return_value = {
            "run_id": RUN,
            "digest": self.digest,
            "state": "approved",
        }
        with self.streams() as (output, errors):
            self.assertEqual(
                box.main(["factory", "approve-edit", RUN, "--digest", self.digest]), 0
            )
            self.assertEqual(
                output.getvalue(), b"Factory edit proposal approval recorded.\n"
            )
            self.assertEqual(errors.getvalue(), "")
        self.call.assert_called_once_with(
            WORKSPACE,
            "approve_edit",
            {"run_id": RUN, "digest": self.digest},
            state_root=self.state,
        )

    def test_status_uses_proposal_metadata_without_requesting_patch_bytes(self):
        proposal = {
            "id": RUN,
            "state": "awaiting_test",
            "label": "Python code proposal",
            "steps": [
                {"label": "Coder", "model": "p/coder", "state": "complete"},
                {
                    "label": "Independent reviewer",
                    "model": "p/reviewer",
                    "state": "complete",
                },
            ],
        }
        status = view(proposal)
        status["workflows"].append({"label": "Python code proposal", "models": {}})
        for state in self.proposal_states:
            proposal["state"] = state
            with (
                self.subTest(state=state),
                patch.object(
                    factory_client, "snapshot", return_value=status
                ) as snapshot,
                self.streams() as (output, errors),
            ):
                self.assertEqual(box.main(["factory", "status"]), 0)
                self.assertIn(
                    f"{RUN}  {state}  Python code proposal\n".encode(),
                    output.getvalue(),
                )
                self.assertIn(
                    b"Independent reviewer (p/reviewer): complete\n", output.getvalue()
                )
                self.assertNotIn(self.patch_text.encode(), output.getvalue())
                self.assertEqual(errors.getvalue(), "")
            snapshot.assert_called_once_with(WORKSPACE, state_root=self.state)
        self.call.assert_not_called()

    def test_status_shows_implementation_test_result_and_failure_reason(self):
        implementation = {
            "id": RUN,
            "workflow": "python-implementation",
            "label": "Python implementation",
            "state": "failed",
            "reason": "test",
            "test_result": "failed",
            "steps": [{"label": "Implementer", "model": "p/a", "state": "complete"}],
        }
        review = {
            "id": OTHER_RUN,
            "workflow": "diff-review",
            "label": "Two-role diff review",
            "state": "failed",
            "reason": "deadline",
            "steps": [],
        }
        status = view(implementation, review)
        status["workflows"].append(
            {
                "id": "python-implementation",
                "label": "Python implementation",
                "models": {},
            }
        )

        def show():
            with (
                patch.object(factory_client, "snapshot", return_value=status),
                self.streams() as (output, _),
            ):
                self.assertEqual(box.main(["factory", "status"]), 0)
                return output.getvalue().decode()

        text = show()
        self.assertIn("Python implementation: models chosen per run\n", text)
        self.assertIn(
            "  Run isolated Python tests: failed\n"
            "  Reason: Isolated tests did not pass\n",
            text,
        )
        self.assertIn("  Reason: Review exceeded its deadline\n", text)
        self.assertNotIn("self-reported", text)

        implementation.update(
            state="awaiting_approval", reason=None, test_result="passed"
        )
        text = show()
        self.assertIn("  Run isolated Python tests: passed\n", text)
        self.assertIn(
            "self-reported, so read the patch before approving: "
            f"oc-box factory inspect-edit {RUN}\n",
            text,
        )
        self.call.assert_not_called()

    def test_help_explains_the_coordinator_goal_input_and_self_reported_test(self):
        for arguments, expected in (
            (
                ["factory", "--help"],
                ("Python implementation", "oc-box factory serve"),
            ),
            (
                ["factory", "implement", "--help"],
                (
                    "Read the goal from stdin",
                    "full base Git commit ID",
                    "committed .py file",
                    "/usr/bin/python3",
                ),
            ),
            (["factory", "approve-edit", "--help"], ("self-reported",)),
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

    def test_invalid_controls_are_rejected_before_selecting_a_workspace(self):
        for command, error in (
            (("propose-edit", "--base", "HEAD", "--path", self.path), "full commit ID"),
            (
                ("propose-edit", "--base", self.base, "--path", "../example.py"),
                "repository-relative",
            ),
            (("inspect-edit", "invalid"), "run ID"),
            (("approve-edit", "invalid", "--digest", self.digest), "run ID"),
            (("approve-edit", RUN, "--digest", "invalid"), "SHA-256"),
        ):
            with (
                self.subTest(command=command),
                self.assertRaisesRegex(box.BoxError, error),
            ):
                box.main(["factory", *command])
        with self.streams(), self.assertRaises(SystemExit) as caught:
            box.main(["factory", "approve-edit", RUN])
        self.assertEqual(caught.exception.code, 2)
        self.find_workspace.assert_not_called()
        self.call.assert_not_called()

    def test_test_edit_rejects_missing_or_invalid_controls(self):
        for run_id, digest, image, message in (
            ("invalid", self.digest, self.image, "run ID"),
            (RUN, "a" * 63, self.image, "SHA-256"),
            (RUN, "A" * 64, self.image, "SHA-256"),
            (RUN, self.digest, "localhost/factory-python-tests:local", "local Podman"),
            (RUN, self.digest, "localhost/tests@" + self.image, "local Podman"),
            (RUN, self.digest, "a" * 64, "local Podman"),
            (RUN, self.digest, "sha256:" + "A" * 64, "local Podman"),
            (RUN, self.digest, "sha256:" + "a" * 63, "local Podman"),
        ):
            with (
                self.subTest(run_id=run_id, digest=digest, image=image),
                self.assertRaisesRegex(box.BoxError, message),
            ):
                box.main(
                    [
                        "factory",
                        "test-edit",
                        run_id,
                        "--digest",
                        digest,
                        "--image",
                        image,
                    ]
                )
        for option, value, missing in (
            ("--digest", self.digest, "--image"),
            ("--image", self.image, "--digest"),
        ):
            with self.subTest(missing=missing), self.streams() as (output, errors):
                with self.assertRaises(SystemExit) as caught:
                    box.main(["factory", "test-edit", RUN, option, value])
                self.assertEqual(caught.exception.code, 2)
                self.assertEqual(output.getvalue(), b"")
                self.assertIn(f"required: {missing}", errors.getvalue())
        self.find_workspace.assert_not_called()
        self.call.assert_not_called()


class FactoryMcpTests(unittest.TestCase):
    def setUp(self):
        self.verify = Mock(return_value=True)
        self.snapshot = Mock(return_value=view())
        self.start = Mock(return_value={"run_id": RUN})
        self.approved = {
            "base": "a" * 40,
            "head": "b" * 40,
            "coder": "fixture/one",
            "reviewer": "fixture/two#deep",
        }

    def protocol(self, *, session=CALLER, approve=True):
        mcp = factory_mcp.MCP(
            session,
            VERSION,
            verify_native=self.verify,
            snapshot=self.snapshot,
            start_review=self.start,
            preset=self.approved if approve else None,
        )
        mcp.reply(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "clientInfo": {"name": "opencode", "version": VERSION},
                    "protocolVersion": "2025-03-26",
                },
            }
        )
        mcp.reply({"jsonrpc": "2.0", "method": "notifications/initialized"})
        mcp.reply({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        mcp.activate()
        return mcp

    @staticmethod
    def call(mcp, tool, args, *, caller=CALLER):
        result = mcp.reply(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": tool,
                    "arguments": args,
                    "_meta": {"ai.opencode/sessionID": caller},
                },
            }
        )["result"]
        text = result["content"][0]["text"]
        return text if result.get("isError") else json.loads(text)

    def test_only_the_admitted_session_can_start_one_fixed_review_or_read_its_status(
        self,
    ):
        mcp = self.protocol()
        start = {"preset": "diff-review"}
        for caller, arguments in (
            (None, start),
            ("ses_other", start),
            (CALLER, {**start, "workspace": WORKSPACE}),
            (CALLER, {**start, "_meta": {"ai.opencode/sessionID": CALLER}}),
        ):
            self.assertIsInstance(
                self.call(mcp, "start_preset", arguments, caller=caller), str
            )
        self.start.assert_not_called()
        self.verify.assert_not_called()
        self.assertEqual(self.call(mcp, "start_preset", start), {"run_id": RUN})
        self.start.assert_called_once_with(self.approved)
        self.snapshot.return_value = view(
            {"id": RUN, "state": "complete", "steps": [], "private": "hidden"},
            {"id": OTHER_RUN, "state": "running", "steps": []},
        )
        self.assertIsInstance(self.call(mcp, "run_status", {"run_id": OTHER_RUN}), str)
        self.assertIsInstance(
            self.call(mcp, "run_status", {"run_id": RUN}, caller="ses_other"), str
        )
        self.assertEqual(
            self.call(mcp, "run_status", {"run_id": RUN}),
            {"run_id": RUN, "state": "complete"},
        )
        self.assertIsInstance(self.call(mcp, "start_preset", start), str)
        self.assertEqual(self.verify.call_count, 2)

    def test_factory_owned_or_unverified_roots_fall_closed(self):
        for session, steps, verified in (
            ("ses_" + "a" * 32, [], True),
            (CALLER, [{"session_id": CALLER}], True),
            (CALLER, [], False),
        ):
            with self.subTest(session=session, steps=steps, verified=verified):
                self.verify.return_value = verified
                self.snapshot.return_value = view(
                    {"id": RUN, "state": "queued", "steps": steps}
                )
                mcp = self.protocol(session=session)
                self.assertEqual(
                    self.call(mcp, "list_presets", {}, caller=session),
                    factory_mcp.DENIED,
                )
        self.start.assert_not_called()

    def test_preset_freezes_the_same_model_for_both_roles(self):
        current = view()
        models = current["workflows"][0]["models"]
        models["reviewer"] = models["coder"]
        captured = factory_mcp._review_models(current)
        self.assertEqual(captured, models)
        self.approved.update(captured)
        self.snapshot.return_value = current
        mcp = self.protocol()

        models["coder"] = "fixture/changed"
        self.assertNotEqual(captured, models)
        self.assertEqual(
            self.call(mcp, "list_presets", {})["presets"][0]["label"],
            "Two-role diff review",
        )
        self.assertEqual(
            self.call(mcp, "start_preset", {"preset": "diff-review"}), {"run_id": RUN}
        )
        self.start.assert_called_once_with({**self.approved, **captured})

    def test_missing_approval_expiry_and_uncertainty_never_retry(self):
        mcp = self.protocol(approve=False)
        self.assertFalse(
            self.call(mcp, "list_presets", {})["presets"][0]["start_allowed"]
        )
        self.assertIsInstance(
            self.call(mcp, "start_preset", {"preset": "diff-review"}), str
        )
        mcp = self.protocol()
        with patch.object(factory_mcp.time, "monotonic", return_value=mcp.deadline()):
            self.assertIn(
                "expired", self.call(mcp, "start_preset", {"preset": "diff-review"})
            )
        self.start.assert_not_called()
        self.start.side_effect = factory_client.FactoryError("unverified")
        self.assertEqual(
            self.call(mcp, "start_preset", {"preset": "diff-review"}),
            factory_mcp.START_UNVERIFIED,
        )
        self.assertIsInstance(
            self.call(mcp, "start_preset", {"preset": "diff-review"}), str
        )
        self.start.assert_called_once()

    def test_host_pump_stops_when_its_private_lease_closes(self):
        mcp = self.protocol()
        lease, owner = socket.socketpair()
        process = subprocess.Popen(
            [sys.executable, "-I", "-c", "import sys; sys.stdin.read()"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            start_new_session=True,
        )
        try:
            with lease, owner:
                owner.close()
                with self.assertRaisesRegex(factory_mcp.BridgeError, "lease ended"):
                    factory_mcp._pump(process, lease, mcp, Mock())
        finally:
            factory_mcp._stop(process)
        self.assertIsNotNone(process.poll())


if __name__ == "__main__":
    unittest.main()

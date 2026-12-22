"""The bounded implementation workflow verifies one seal before manual approval."""

import json
import os
import socket
import threading
import unittest
from contextlib import ExitStack, contextmanager
from unittest.mock import patch

from oc_box import (
    factory_client,
    factory_edit,
    factory_native,
    factory_service,
    factory_test_input,
    factory_test_runner,
)
from test_factory_proposal import (
    BASE,
    FILE,
    GOAL,
    IMAGE,
    REPLACEMENT,
    SOURCE,
    WORKSPACE,
    run_book,
)


MODELS = {
    "implementer": "example-a/code",
    "reviewer": "example-b/correctness",
    "independent_reviewer": "example-c/regressions",
}
PLAN = "Change only the return value to 42."
DRAFT = json.dumps({"replacement": REPLACEMENT})
CANDIDATE = factory_edit.build_candidate(BASE, FILE, SOURCE, DRAFT)
BUNDLE = b"synthetic committed object bundle"
ARCHIVE = b"synthetic verified candidate archive"


class WorkflowNative:
    def __init__(self, book, run_id, *, models=MODELS):
        self.book = book
        self.run_id = run_id
        self.models = list(models.values())
        self.steps = {step["session_id"]: step for step in book._find(run_id)["steps"]}
        self.opened = []
        self.submitted = {}
        self.interrupted = []
        self.replies = {"plan": json.dumps({"plan": PLAN}), "implement": DRAFT}
        self.review_calls = []
        self.on_review = lambda role: None
        self.owner = True

    @contextmanager
    def connection(self):
        yield self

    def _check(self):
        if not self.owner:
            raise factory_native.NativeError("owner")

    def check_models(self, models):
        assert models == self.models

    def capture_file(self, base, path):
        assert (base, path) == (BASE, FILE)
        return SOURCE

    def capture_test_tree(self, base):
        assert base == BASE
        return BUNDLE

    def ensure_session(self, session_id, model):
        step = self.steps[session_id]
        assert step["model"] == model
        assert step["state"] == "creating"
        assert session_id not in self.opened
        self.opened.append(session_id)

    def submit(self, session_id, message_id, text):
        step = self.steps[session_id]
        assert step["message_id"] == message_id
        assert step["state"] == "submitting"
        assert step["id"] not in self.submitted
        self.submitted[step["id"]] = json.loads(text.rsplit("\nInput JSON:\n", 1)[1])

    def result(self, session_id, message_id, model):
        step = self.steps[session_id]
        assert (step["message_id"], step["model"]) == (message_id, model)
        assert set(self.submitted) >= {step["id"]}
        role = step["id"]
        if role in MODELS and role != "implementer":
            self.review_calls.append(role)
            self.on_review(role)
        reply = self.replies.get(
            role, json.dumps({"digest": CANDIDATE.digest, "decision": "approve"})
        )
        if isinstance(reply, Exception):
            raise reply
        return reply

    def interrupt(self, session_id):
        self.interrupted.append(session_id)


class ImplementationWorkflowTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.book, directory = stack.enter_context(run_book())
        self.state_path = directory / "runs-v2.json"
        self.stop = threading.Event()
        self.payload = {
            "workflow": factory_client.IMPLEMENTATION_WORKFLOW,
            "workflow_version": factory_client.IMPLEMENTATION_WORKFLOW_VERSION,
            "request_key": factory_client.new_review_request_key(self.book.generation),
            "base": BASE,
            "path": FILE,
            "goal": GOAL,
            "image": IMAGE,
            "source": "studio",
            **MODELS,
        }

    def start(self, **overrides):
        return self.book.request("start_workflow", {**self.payload, **overrides})[
            "run_id"
        ]

    def row(self):
        return self.book.request("snapshot", {})["runs"][0]

    def stages(self):
        return {stage["id"]: stage for stage in self.row()["stages"]}

    def drive(self, native, runner):
        def verify_archive(candidate, bundle):
            self.assertEqual((candidate, bundle), (CANDIDATE, BUNDLE))
            return ARCHIVE

        with (
            patch.object(
                factory_test_input, "build_archive", side_effect=verify_archive
            ),
            patch.object(factory_test_runner, "run_tests", side_effect=runner),
        ):
            factory_service._drive_implementation(
                self.book,
                self.book.claim(self.stop),
                self.stop,
                native.connection,
                factory_native.NativeError,
            )

    def assert_approval_refused(self, run_id, *, code="not-approvable"):
        with self.assertRaises(factory_client.FactoryError) as failure:
            self.book.request(
                "approve_edit", {"run_id": run_id, "digest": CANDIDATE.digest}
            )
        self.assertEqual(failure.exception.code, code)

    def test_exact_candidate_is_verified_in_parallel_and_approved_only_manually(self):
        models = dict.fromkeys(MODELS, "example-a/shared")
        run_id = self.start(**models)
        native = WorkflowNative(self.book, run_id, models=models)
        runner_started = threading.Event()
        both_reviews = threading.Event()

        def runner(image, archive, stop, cancelled):
            self.assertEqual((image, archive), (IMAGE, ARCHIVE))
            self.assertIsNot(stop, self.stop)
            saved = json.loads(self.state_path.read_bytes())["runs"][0]
            self.assertEqual(
                (saved["digest"], saved["test_result"]), (CANDIDATE.digest, "running")
            )
            self.assertFalse(cancelled())
            runner_started.set()
            self.assertTrue(
                both_reviews.wait(4), "both reviews must overlap the runner"
            )
            return True

        def review(role):
            self.assertTrue(runner_started.wait(4))
            self.assertEqual(
                set(native.submitted),
                {"plan", "implement", "reviewer", "independent_reviewer"},
            )
            if role == "independent_reviewer":
                self.assert_approval_refused(run_id)
                both_reviews.set()

        native.on_review = review
        self.drive(native, runner)
        self.assertEqual(len(native.opened), 4)
        self.assertEqual(native.submitted["implement"]["plan"], PLAN)
        for role in ("reviewer", "independent_reviewer"):
            self.assertEqual(native.submitted[role]["patch"], CANDIDATE.patch)
            self.assertEqual(native.submitted[role]["digest"], CANDIDATE.digest)
            self.assertEqual(native.submitted[role]["goal"], GOAL)
            self.assertEqual(self.stages()[role]["outcome"], "accepted")
            target = self.book.request(
                "finding_target", {"run_id": run_id, "role": role}
            )
            self.assertEqual(target["model"], models[role])
        self.assertEqual(
            self.stages()["approve"]["depends_on"],
            ["reviewer", "independent_reviewer", "test"],
        )
        self.assertEqual(self.row()["state"], "awaiting_approval")
        self.assertEqual(self.stages()["test"]["outcome"], "passed")
        self.assertEqual(
            self.book.request("inspect_edit", {"run_id": run_id})["patch"],
            CANDIDATE.patch,
        )
        with self.assertRaisesRegex(factory_client.FactoryError, "does not match"):
            self.book.request("approve_edit", {"run_id": run_id, "digest": "0" * 64})
        with self.assertRaisesRegex(
            factory_client.FactoryError, "not available for testing"
        ):
            self.book.request(
                "test_edit",
                {"run_id": run_id, "digest": CANDIDATE.digest, "image": IMAGE},
            )
        approved = self.book.request(
            "approve_edit", {"run_id": run_id, "digest": CANDIDATE.digest}
        )
        self.assertEqual(approved["state"], "approved")
        self.book = factory_service._RunBook(self.book.directory, WORKSPACE)
        self.assertEqual(self.row()["state"], "approved")
        self.assertFalse(self.row()["patch_available"])
        private = self.state_path.read_text() + json.dumps(self.row())
        for text in (GOAL, PLAN, "return 40", "return 42", ARCHIVE.decode()):
            self.assertNotIn(text, private)

    def test_rejection_and_test_failures_block_approval_and_keep_sibling_results(self):
        for plan, review, test, state in (
            (None, None, False, "test_failed"),
            (None, None, 1, "test_failed"),
            (
                None,
                None,
                factory_test_runner.TestRunnerError("cleanup", uncertain=True),
                "uncertain",
            ),
            (
                None,
                {"digest": CANDIDATE.digest, "decision": "changes-requested"},
                True,
                "changes_requested",
            ),
            (None, {"digest": "0" * 64, "decision": "approve"}, True, "failed"),
            ({"plan": PLAN, "path": "different.py"}, None, True, "failed"),
        ):
            with self.subTest(state=state, review=review, test=test, plan=plan):
                run_id = self.start(
                    request_key=factory_client.new_review_request_key(
                        self.book.generation
                    )
                )
                native = WorkflowNative(self.book, run_id)
                if plan is not None:
                    native.replies["plan"] = json.dumps(plan)
                if review is not None:
                    native.replies["reviewer"] = json.dumps(review)

                def runner(*_):
                    self.assertIsNone(plan, "invalid plan must never admit a runner")
                    if isinstance(test, Exception):
                        raise test
                    return test

                self.drive(native, runner)
                self.assertEqual(self.row()["state"], state)
                self.assertEqual(self.stages()["approve"]["state"], "blocked")
                if plan is None:
                    self.assertEqual(
                        self.stages()["independent_reviewer"]["outcome"], "accepted"
                    )
                else:
                    self.assertEqual(set(native.submitted), {"plan"})
                    self.assertEqual(self.stages()["test"]["state"], "blocked")
                self.assert_approval_refused(run_id)
                self.book = factory_service._RunBook(self.book.directory, WORKSPACE)
                self.assertEqual(self.row()["state"], state)

    def test_lost_owner_and_restart_cannot_resume_or_approve(self):
        run_id = self.start()
        native = WorkflowNative(self.book, run_id)

        def lose_owner(role):
            if role == "independent_reviewer":
                self.stop.set()
                native.owner = False
                raise factory_native.NativeError("owner")

        def runner(*_):
            self.assertTrue(self.stop.wait(4))
            raise factory_test_runner.TestRunnerError("cleanup", uncertain=True)

        native.on_review = lose_owner
        self.drive(native, runner)
        self.assertEqual(native.interrupted, [])
        self.assertEqual(self.row()["state"], "uncertain")
        self.assertEqual(self.stages()["reviewer"]["outcome"], "accepted")
        self.assertEqual(self.stages()["test"]["state"], "uncertain")
        self.book = factory_service._RunBook(self.book.directory, WORKSPACE)
        self.assertEqual(self.start(), run_id)
        self.assert_approval_refused(run_id)
        with self.assertRaisesRegex(factory_client.FactoryError, "pending outcome"):
            self.book.request("reconcile_run", {"run_id": run_id})

    def test_attachment_loss_cancels_the_runner_after_both_reviews_are_saved(self):
        run_id = self.start()
        native = WorkflowNative(self.book, run_id)
        reviews_saved = threading.Event()
        record_review = self.book.record_implementation_review

        def record(*args):
            record_review(*args)
            if args[1] == "independent_reviewer":
                reviews_saved.set()

        def runner(_image, _archive, stop, _cancelled):
            self.assertTrue(reviews_saved.wait(4))
            native.owner = False
            self.assertTrue(
                stop.wait(4), "attachment loss must cancel the remaining test"
            )
            self.assertFalse(self.stop.is_set())
            raise factory_test_runner.TestRunnerError("cancelled")

        with patch.object(
            self.book, "record_implementation_review", side_effect=record
        ):
            self.drive(native, runner)
        self.assertEqual(native.interrupted, [])
        row = self.row()
        self.assertEqual((row["state"], row["test_result"]), ("cancelled", "cancelled"))
        self.assertEqual(self.stages()["reviewer"]["outcome"], "accepted")
        self.assertEqual(self.stages()["independent_reviewer"]["outcome"], "accepted")
        self.assert_approval_refused(run_id)

    def test_explicit_review_owner_error_fences_the_remaining_native_work(self):
        run_id = self.start()
        native = WorkflowNative(self.book, run_id)
        native.replies["reviewer"] = factory_native.NativeError("owner")

        def runner(_image, _archive, stop, _cancelled):
            self.assertTrue(stop.wait(4))
            self.assertFalse(self.stop.is_set())
            # A pass delivered after the fence cannot count toward approval.
            return True

        self.drive(native, runner)
        self.assertEqual(native.review_calls, ["reviewer"])
        self.assertEqual(native.interrupted, [])
        row = self.row()
        self.assertEqual((row["state"], row["test_result"]), ("uncertain", "cancelled"))
        self.assert_approval_refused(run_id)

    def test_failed_state_write_signals_the_runner_before_waiting_for_it(self):
        run_id = self.start()
        native = WorkflowNative(self.book, run_id)
        runner_started = threading.Event()
        runner_cancelled = threading.Event()
        replace = os.replace

        def fail_second_review_save(*args, **kwargs):
            if self.book._find(run_id)["review_results"]["independent_reviewer"]:
                self.assertTrue(runner_started.wait(4))
                raise OSError("synthetic state write failure")
            return replace(*args, **kwargs)

        def runner(_image, _archive, stop, _cancelled):
            runner_started.set()
            self.assertTrue(
                stop.wait(4), "save failure must signal before executor shutdown"
            )
            self.assertFalse(self.stop.is_set())
            runner_cancelled.set()
            return True

        with (
            patch.object(
                factory_service.os, "replace", side_effect=fail_second_review_save
            ),
            self.assertRaises(factory_client.FactoryError) as failure,
        ):
            self.drive(native, runner)
        self.assertEqual(failure.exception.code, "storage")
        self.assertTrue(runner_cancelled.is_set())
        self.assertTrue(self.book.broken)
        saved = json.loads(self.state_path.read_bytes())["runs"][0]
        self.assertEqual(saved["test_result"], "running")
        self.book = factory_service._RunBook(self.book.directory, WORKSPACE)
        self.assertEqual(self.row()["state"], "uncertain")
        self.assertEqual(self.stages()["test"]["state"], "uncertain")
        self.assertEqual(self.stages()["reviewer"]["outcome"], "accepted")
        self.assertIsNone(self.stages()["independent_reviewer"]["outcome"])
        self.assert_approval_refused(run_id)

    def test_restart_revokes_unapproved_artifact_and_keeps_start_receipt(self):
        models = dict.fromkeys(MODELS, "example-a/shared")
        run_id = self.start(**models)
        self.assertEqual(self.start(**models), run_id)
        with self.assertRaisesRegex(factory_client.FactoryError, "different inputs"):
            self.start(image="sha256:" + "a" * 64, **models)
        self.drive(WorkflowNative(self.book, run_id, models=models), lambda *_: True)
        self.assertEqual(self.row()["state"], "awaiting_approval")
        self.book = factory_service._RunBook(self.book.directory, WORKSPACE)
        self.assertEqual(self.start(**models), run_id)
        with self.assertRaisesRegex(factory_client.FactoryError, "different inputs"):
            self.start(**{**models, "independent_reviewer": "example-a/shared#high"})
        self.assertEqual(
            (self.row()["state"], self.row()["reason"]), ("failed", "artifact")
        )
        self.assertEqual(self.stages()["test"]["state"], "complete")
        self.assertFalse(self.row()["patch_available"])
        self.assert_approval_refused(run_id)

    def test_admission_rejects_mutable_inputs_and_invalid_model_refs(self):
        for overrides in (
            {"base": "HEAD"},
            {"path": "../other.py"},
            {"image": "python:latest"},
            {"goal": ""},
            {"workflow_version": True},
            {"steps": []},
            {"independent_reviewer": "no-provider"},
            {"independent_reviewer": None},
        ):
            with (
                self.subTest(overrides=overrides),
                self.assertRaises(factory_client.FactoryError),
            ):
                self.start(**overrides)
        self.assertEqual(self.book.data["runs"], [])

    def test_running_test_intent_is_unverified_on_restart_and_retained_candidate_is_required(
        self,
    ):
        run_id = self.start()

        def runner(*_):
            with run_book() as (backup, directory):
                copied_state = directory / "runs-v2.json"
                copied_state.write_bytes(self.state_path.read_bytes())
                copied_state.chmod(0o600)
                reopened = factory_service._RunBook(backup.directory, WORKSPACE)
                row = reopened.request("snapshot", {})["runs"][0]
                self.assertEqual(
                    (row["id"], row["state"], row["test_result"]),
                    (run_id, "uncertain", "unverified"),
                )
                self.assertFalse(row["patch_available"])
            with self.book.condition:
                self.book._patches.pop(run_id)
            return True

        self.drive(WorkflowNative(self.book, run_id), runner)
        self.assertEqual(
            (self.row()["state"], self.row()["reason"]), ("failed", "artifact")
        )
        self.assert_approval_refused(run_id)

    def test_full_status_fits_the_wire_without_widening_the_patch_limit(self):
        models = ["a" * 63 + "/" + marker * 127 + "#" + "d" * 63 for marker in "abc"]
        for _ in range(factory_service._MAX_RUNS):
            run = self.book._queue_implementation(
                {
                    **self.payload,
                    "implementer": models[0],
                    "reviewer": models[1],
                    "independent_reviewer": models[2],
                    "base": "a" * 64,
                    "path": "a" * 197 + ".py",
                }
            )
            for step in run["steps"]:
                step["state"] = "complete"
            run.update(
                state="approved",
                digest=CANDIDATE.digest,
                test_result="passed",
                review_results=dict.fromkeys(
                    ("reviewer", "independent_reviewer"), "accepted"
                ),
            )
        response = {
            "version": factory_client.VERSION,
            "workspace_id": WORKSPACE,
            "data": self.book.request("snapshot", {}),
        }
        status = factory_client.encode_record(
            response, factory_client.reply_limit("snapshot")
        )
        self.assertGreater(len(status), factory_client.reply_limit("inspect_edit"))
        self.assertEqual(
            len(json.loads(status)["data"]["runs"]), factory_service._MAX_RUNS
        )

    def test_client_admits_maximum_unicode_goal_and_explicit_model_refs(self):
        address = self.state_path.with_name("factory.sock")
        with socket.socket(socket.AF_UNIX) as server:
            server.settimeout(4)
            server.bind(str(address))
            server.listen(1)

            def answer():
                stream, _ = server.accept()
                with stream:
                    factory_service._answer(stream, self.book, WORKSPACE, lambda: True)

            owner = threading.Thread(target=answer)
            owner.start()
            try:
                with patch.object(factory_client, "address", return_value=address):
                    result = factory_client.start_implementation_workflow(
                        WORKSPACE,
                        base="a" * 64,
                        path="a" * 197 + ".py",
                        goal="é" * 512,
                        image=IMAGE,
                        implementer="a" * 63 + "/" + "a" * 127 + "#" + "a" * 63,
                        reviewer="b" * 63 + "/" + "b" * 127 + "#" + "b" * 63,
                        independent_reviewer="c" * 63
                        + "/"
                        + "c" * 127
                        + "#"
                        + "c" * 63,
                        source="studio",
                        request_key=self.payload["request_key"],
                        expected_generation=self.book.generation,
                    )
            finally:
                owner.join(5)
        self.assertFalse(owner.is_alive())
        self.assertEqual(result, {"run_id": self.row()["id"]})
        self.assertEqual(self.book._goals[result["run_id"]], "é" * 512)
        self.assertNotIn("\\u00e9", self.state_path.read_text())

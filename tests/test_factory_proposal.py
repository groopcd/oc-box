"""The code proposal stays bound to one candidate from writer to approval."""

import json
import os
from contextlib import contextmanager
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from oc_box import factory_client, factory_edit, factory_service, factory_test_input


BASE = "a" * 40
FILE = "src/example.py"
SOURCE = "def answer():\n    return 40\n"
REPLACEMENT = "def answer():\n    return 42\n"
GOAL = "Update the synthetic example answer"
WORKSPACE = "1" * 32
MODELS = {"coder": "example-a/code", "reviewer": "example-b/review#high"}
START = {"base": BASE, "path": FILE, "goal": GOAL}
IMAGE = "sha256:" + "b" * 64


class NativeError(Exception):
    pass


class Native:
    def __init__(
        self,
        *,
        replacement=REPLACEMENT,
        decision="approve",
        wrong_digest=False,
        models=MODELS,
    ):
        self.models = list(models.values())
        self.calls = []
        self.draft = json.dumps({"replacement": replacement})
        self.decision = decision
        self.wrong_digest = wrong_digest

    @contextmanager
    def connection(self):
        yield self

    def check_models(self, models):
        assert models == self.models

    def capture_file(self, base, path):
        assert (base, path) == (BASE, FILE)
        return SOURCE

    def capture_test_tree(self, base):
        assert base == BASE
        return b"synthetic committed tree"

    def ensure_session(self, session_id, model):
        self.calls.append(("open", session_id, model))

    def submit(self, session_id, message_id, text):
        self.calls.append(("submit", session_id, message_id, text))

    def result(self, session_id, message_id, model):
        assert ("open", session_id, model) in self.calls
        self.calls.append(("result", session_id, message_id))
        if sum(call[0] == "open" for call in self.calls) == 1:
            return self.draft
        candidate = factory_edit.build_candidate(BASE, FILE, SOURCE, self.draft)
        return json.dumps(
            {
                "digest": "0" * 64 if self.wrong_digest else candidate.digest,
                "decision": self.decision,
                "notes": "Synthetic review prose",
            }
        )


@contextmanager
def run_book():
    with tempfile.TemporaryDirectory() as name:
        fd = os.open(name, os.O_DIRECTORY | os.O_RDONLY)
        try:
            book = factory_service._RunBook(fd, WORKSPACE)
            book.request("configure_review", MODELS)
            yield book, Path(name)
        finally:
            os.close(fd)


def drive(book, native, **models):
    queued = book.request("start_edit", {**START, **models})
    stop = threading.Event()
    factory_service._drive_edit(
        book, book.claim(stop), stop, native.connection, NativeError
    )
    return queued["run_id"]


def test_request(run_id, digest):
    return {"run_id": run_id, "digest": digest, "image": IMAGE}


def drive_test(book, native, request, runner):
    book.request("test_edit", request)
    stop = threading.Event()
    claimed = book.claim(stop)
    assert claimed["state"] == "testing"

    def archive(candidate, bundle):
        assert (candidate.base, candidate.path, candidate.digest) == (
            BASE,
            FILE,
            request["digest"],
        )
        assert bundle == b"synthetic committed tree"
        return b"synthetic candidate archive"

    with patch.object(factory_test_input, "build_archive", side_effect=archive):
        factory_service._drive_test(
            book, claimed, stop, native.connection, NativeError, runner
        )


class FactoryProposalTests(unittest.TestCase):
    def test_refused_source_capture_does_not_open_a_model_session(self):
        class MissingSource(Native):
            def capture_file(self, base, path):
                raise NativeError("capture-file")

        with run_book() as (book, _):
            native = MissingSource()
            run_id = drive(book, native)
            run = book.request("snapshot", {})["runs"][0]
            self.assertEqual(
                (run["id"], run["state"], run["reason"]), (run_id, "failed", "capture")
            )
            self.assertEqual(native.calls, [])

    def test_retiring_an_uncertain_proposal_frees_capacity_without_replaying(self):
        with run_book() as (book, _), patch.object(factory_service, "_MAX_RUNS", 1):
            queued = book.request("start_edit", START)
            run_id = queued["run_id"]
            with self.assertRaises(factory_client.FactoryError) as premature:
                book.request("retire_edit", queued)
            self.assertEqual(premature.exception.code, "not-retirable")
            job = book.claim(threading.Event())
            book.take_goal(run_id)
            book.update(run_id, role="coder", state="submitting")
            book.settle(run_id, "uncertain", "admission")
            with self.assertRaises(factory_client.FactoryError) as full:
                book.request("start_review", {"base": "main", "head": "HEAD"})
            self.assertEqual(full.exception.code, "busy")

            receipt = book.request("retire_edit", queued)
            self.assertEqual(receipt, {"run_id": run_id, "state": "retired"})
            book = factory_service._RunBook(book.directory, WORKSPACE)
            row = book.request("snapshot", {})["runs"][0]
            self.assertEqual((row["state"], row["reason"]), ("retired", "admission"))
            self.assertEqual(row["steps"][0]["state"], "uncertain")
            self.assertEqual(
                row["steps"][0]["session_id"], job["steps"][0]["session_id"]
            )
            replacement = book.request("start_review", {"base": "main", "head": "HEAD"})
            self.assertEqual(
                [run["id"] for run in book.request("snapshot", {})["runs"]],
                [replacement["run_id"]],
            )

    def test_writer_and_independent_review_precede_an_exact_manual_approval(self):
        with run_book() as (book, directory):
            models = dict.fromkeys(MODELS, "example-c/shared")
            native = Native(models=models)
            run_id = drive(book, native, **models)
            self.assertEqual(
                [call[0] for call in native.calls], ["open", "submit", "result"] * 2
            )
            self.assertNotEqual(native.calls[0][1], native.calls[3][1])
            self.assertEqual(
                [native.calls[i][2] for i in (0, 3)], list(models.values())
            )
            row = book.request("snapshot", {})["runs"][0]
            self.assertEqual(
                (row["id"], row["workflow"], row["path"], row["state"]),
                (run_id, "patch-proposal", FILE, "awaiting_test"),
            )
            patch = book.request("inspect_edit", {"run_id": run_id})
            self.assertEqual(patch["digest"], row["digest"])
            self.assertIn("+    return 42", patch["patch"])
            self.assertIn(patch["digest"], native.calls[4][3])
            sealed_input = json.loads(
                native.calls[4][3].rsplit("\nInput JSON:\n", 1)[1]
            )
            self.assertEqual(sealed_input["patch"], patch["patch"])
            with self.assertRaises(factory_client.FactoryError) as untested:
                book.request(
                    "approve_edit", {"run_id": run_id, "digest": patch["digest"]}
                )
            self.assertEqual(untested.exception.code, "not-approvable")
            with self.assertRaises(factory_client.FactoryError) as stale:
                book.request("test_edit", test_request(run_id, "0" * 64))
            self.assertEqual(stale.exception.code, "digest-mismatch")

            def passing_runner(image, archive, stop, cancelled):
                self.assertEqual(
                    (image, archive), (IMAGE, b"synthetic candidate archive")
                )
                self.assertFalse(stop.is_set())
                self.assertFalse(cancelled())
                return True

            drive_test(
                book, native, test_request(run_id, patch["digest"]), passing_runner
            )
            tested = book.request("snapshot", {})["runs"][0]
            self.assertEqual(
                (tested["state"], tested["test_result"], tested["test_image"]),
                ("awaiting_approval", "passed", IMAGE),
            )
            with self.assertRaises(factory_client.FactoryError) as wrong:
                book.request("approve_edit", {"run_id": run_id, "digest": "0" * 64})
            self.assertEqual(wrong.exception.code, "digest-mismatch")
            self.assertEqual(
                book.request(
                    "approve_edit", {"run_id": run_id, "digest": patch["digest"]}
                )["state"],
                "approved",
            )
            saved = (directory / "runs-v2.json").read_text()
            snapshot = json.dumps(book.request("snapshot", {}))
            for content in (GOAL, "return 40", "return 42", "Synthetic review prose"):
                self.assertNotIn(content, saved)
                self.assertNotIn(content, snapshot)
            reopened = factory_service._RunBook(book.directory, WORKSPACE)
            status = reopened.request("snapshot", {})["runs"][0]
            self.assertEqual(status["state"], "approved")
            self.assertFalse(status["patch_available"])
            with self.assertRaises(factory_client.FactoryError):
                reopened.request("inspect_edit", {"run_id": run_id})

    def test_failed_or_cancelled_tests_do_not_authorize_approval(self):
        with run_book() as (book, _):
            native = Native()
            run_id = drive(book, native)
            digest = book.request("inspect_edit", {"run_id": run_id})["digest"]
            request = test_request(run_id, digest)
            drive_test(book, native, request, lambda *args: False)
            row = book.request("snapshot", {})["runs"][0]
            self.assertEqual(
                (row["state"], row["test_result"]), ("test_failed", "failed")
            )
            with self.assertRaises(factory_client.FactoryError) as failed:
                book.request("approve_edit", {"run_id": run_id, "digest": digest})
            self.assertEqual(failed.exception.code, "not-approvable")

            def cancelled_runner(image, archive, stop, cancelled):
                book.request("cancel_run", {"run_id": run_id})
                self.assertTrue(cancelled())
                return True

            drive_test(book, native, request, cancelled_runner)
            row = book.request("snapshot", {})["runs"][0]
            self.assertEqual(
                (row["state"], row["test_result"]), ("cancelled", "cancelled")
            )
            self.assertFalse(row["patch_available"])
            with self.assertRaises(factory_client.FactoryError):
                book.request("approve_edit", {"run_id": run_id, "digest": digest})

    def test_restart_never_replays_or_approves_an_unverified_test(self):
        with run_book() as (book, _):
            run_id = drive(book, Native())
            digest = book.request("inspect_edit", {"run_id": run_id})["digest"]
            book.request("test_edit", test_request(run_id, digest))
            self.assertEqual(book.claim(threading.Event())["state"], "testing")
            recovered = factory_service._RunBook(book.directory, WORKSPACE)
            row = recovered.request("snapshot", {})["runs"][0]
            self.assertEqual(
                (row["state"], row["test_result"], row["test_image"]),
                ("uncertain", "unverified", IMAGE),
            )
            for action, request, code in (
                ("test_edit", test_request(run_id, digest), "not-testable"),
                (
                    "approve_edit",
                    {"run_id": run_id, "digest": digest},
                    "not-approvable",
                ),
            ):
                with (
                    self.subTest(action=action),
                    self.assertRaises(factory_client.FactoryError) as refused,
                ):
                    recovered.request(action, request)
                self.assertEqual(refused.exception.code, code)
            self.assertEqual(
                recovered.request("retire_edit", {"run_id": run_id})["state"], "retired"
            )

    def test_review_role_can_request_changes_but_cannot_approve_for_the_user(self):
        with run_book() as (book, _):
            run_id = drive(book, Native(decision="changes-requested"))
            inspected = book.request("inspect_edit", {"run_id": run_id})
            self.assertEqual(inspected["state"], "changes_requested")
            with self.assertRaises(factory_client.FactoryError) as error:
                book.request(
                    "approve_edit", {"run_id": run_id, "digest": inspected["digest"]}
                )
            self.assertEqual(error.exception.code, "not-approvable")

    def test_invalid_candidate_or_mismatched_review_does_not_make_a_patch_available(
        self,
    ):
        for native, stage_count in (
            (Native(replacement="def :\n"), 1),
            (Native(wrong_digest=True), 2),
        ):
            with self.subTest(stage_count=stage_count), run_book() as (book, _):
                run_id = drive(book, native)
                self.assertEqual(
                    sum(call[0] == "open" for call in native.calls), stage_count
                )
                self.assertEqual(
                    book.request("snapshot", {})["runs"][0]["state"], "failed"
                )
                with self.assertRaises(factory_client.FactoryError):
                    book.request("inspect_edit", {"run_id": run_id})

    def test_restart_requires_a_new_proposal_if_the_unapproved_patch_was_lost(self):
        with run_book() as (book, _):
            run_id = drive(book, Native())
            reopened = factory_service._RunBook(book.directory, WORKSPACE)
            result = reopened.request("snapshot", {})["runs"][0]
            self.assertEqual(
                (result["id"], result["state"], result["reason"]),
                (run_id, "failed", "artifact"),
            )
            self.assertFalse(result["patch_available"])
            with self.assertRaises(factory_client.FactoryError):
                reopened.request(
                    "approve_edit", {"run_id": run_id, "digest": result["digest"]}
                )

    def test_existing_approved_receipt_is_not_relabeled_as_tested(self):
        with run_book() as (book, _):
            run_id = drive(book, Native())
            # Version-one Factory records predated the isolated test gate.
            record = book.data["runs"][0]
            record["state"] = "approved"
            del record["test_image"], record["test_result"]
            book.save()
            recovered = factory_service._RunBook(book.directory, WORKSPACE)
            row = recovered.request("snapshot", {})["runs"][0]
            self.assertEqual(
                (row["id"], row["state"], row["test_result"]), (run_id, "approved", "")
            )
            self.assertFalse(row["patch_available"])

    def test_proposal_refuses_an_unpinned_or_unsafe_request(self):
        with run_book() as (book, _):
            for bad in (
                {"base": "main"},
                {"path": "../secret.py"},
                {"goal": "t" * 1025},
                {"source": "studio"},
            ):
                with (
                    self.subTest(bad=tuple(bad)),
                    self.assertRaises(factory_client.FactoryError),
                ):
                    book.request("start_edit", {**START, **bad})
            self.assertEqual(book.request("snapshot", {})["runs"], [])

import json
import os
import socket
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from oc_box import factory_client, factory_native, factory_service
from test_factory_service import BASE, HEAD, MODELS, WORKSPACE, Native


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.state = Path(root.name) / "runs-v2.json"
        self.fd = os.open(root.name, os.O_DIRECTORY | os.O_RDONLY)
        self.addCleanup(os.close, self.fd)
        self.book = factory_service._RunBook(self.fd, WORKSPACE)
        self.book.request("configure_review", MODELS)
        self.stop = threading.Event()

    def request_payload(self):
        return {
            "workflow": "diff-review",
            "workflow_version": 1,
            "request_key": factory_client.new_review_request_key(self.book.generation),
            "base": "main",
            "head": "HEAD",
            "source": "studio",
            **MODELS,
        }

    def start(self):
        return self.book.request("start_workflow", self.request_payload())

    def drive(self, native):
        factory_service._drive_run(
            self.book,
            self.book.claim(self.stop),
            self.stop,
            native.connection,
            factory_native.NativeError,
        )

    def stages(self):
        return {
            stage["id"]: (stage["state"], stage["depends_on"])
            for stage in self.book.request("snapshot", {})["runs"][0]["stages"]
        }

    def wire_start(self, payload, generation=None, *, lose_reply=False, owner=True):
        request = {
            "version": factory_client.VERSION,
            "workspace_id": WORKSPACE,
            "action": "start_workflow",
            "payload": payload,
        }
        if generation is not None:
            request["generation"] = generation
        client, server = socket.socketpair()
        with client, server:
            client.sendall(
                factory_client.encode_record(request, factory_client.REQUEST_LIMIT)
            )
            if lose_reply:
                client.close()
                with self.assertRaises(BrokenPipeError):
                    factory_service._answer(server, self.book, WORKSPACE, lambda: owner)
                return None
            factory_service._answer(server, self.book, WORKSPACE, lambda: owner)
            return factory_client.read_record(client, factory_client.REPLY_LIMIT)

    def test_receipt_survives_lost_reply_and_restart_with_original_inputs(self):
        models = dict.fromkeys(MODELS, "example-c/per-run#high")
        payload = {**self.request_payload(), **models}
        generation = self.book.generation
        for invalid, expected, alive, error in (
            (payload, None, True, "unavailable"),
            (payload, "0" * 32, True, "unavailable"),
            (payload, generation, False, "unavailable"),
            ({**payload, "workflow_version": True}, generation, True, "invalid"),
            ({**payload, "workflow_version": 2}, generation, True, "invalid"),
            ({**payload, "steps": []}, generation, True, "invalid"),
        ):
            with self.subTest(
                error=error, generation=expected, alive=alive, payload=invalid
            ):
                self.assertEqual(
                    self.wire_start(invalid, expected, owner=alive)["error"], error
                )
        self.assertEqual(self.book.request("snapshot", {})["runs"], [])
        self.wire_start(payload, generation, lose_reply=True)
        native = Native(models=models)
        self.drive(native)
        self.book.request("configure_review", {**MODELS, "coder": "example-c/another"})
        runs = self.book.request("snapshot", {})["runs"]
        self.assertEqual((len(runs), runs[0]["base"], runs[0]["head"]), (1, BASE, HEAD))
        self.assertEqual(list(native.sessions.values()), list(models.values()))
        self.assertNotIn(payload["request_key"], json.dumps(runs))
        expected = {"run_id": runs[0]["id"]}
        before = self.state.read_bytes()
        self.assertEqual(self.wire_start(payload, generation)["data"], expected)
        for changed in (
            {"base": BASE},
            {"coder": "example-c/another"},
            {"reviewer": "example-c/per-run"},
            {"source": "textual"},
        ):
            self.assertEqual(
                self.wire_start({**payload, **changed}, generation)["error"],
                "request-conflict",
            )
        self.book = factory_service._RunBook(self.fd, WORKSPACE)
        self.assertEqual(self.wire_start(payload, generation)["error"], "unavailable")
        self.assertEqual(
            self.wire_start(payload, self.book.generation)["data"], expected
        )
        self.assertEqual(self.state.read_bytes(), before)
        self.assertEqual(len(native.submitted), 2)

    def test_concurrent_retries_and_eviction_cannot_admit_a_second_run(self):
        payload = self.request_payload()
        ready = threading.Barrier(2, timeout=3)

        def start_together():
            ready.wait()
            return self.book.request("start_workflow", payload)

        with patch.object(factory_service, "_MAX_RUNS", 1):
            with ThreadPoolExecutor(max_workers=2) as pool:
                first = pool.submit(start_together)
                second = pool.submit(start_together)
                self.assertEqual(first.result(timeout=3), second.result(timeout=3))
            self.assertEqual(len(self.book.request("snapshot", {})["runs"]), 1)
            self.book.request("cancel_run", first.result())
            second = self.start()
            for restart in (False, True):
                if restart:
                    self.book = factory_service._RunBook(self.fd, WORKSPACE)
                response = self.wire_start(payload, self.book.generation)
                self.assertEqual(response.get("error"), "receipt-expired")
                self.assertEqual(
                    self.book.request("snapshot", {})["runs"][0]["id"], second["run_id"]
                )

    def test_receipt_capacity_does_not_prevent_lookup(self):
        with patch.object(factory_service, "_MAX_START_REQUESTS", 1):
            payload = self.request_payload()
            accepted = self.book.request("start_workflow", payload)
            with self.assertRaises(factory_client.FactoryError) as full:
                self.start()
            self.assertEqual(full.exception.code, "receipt-capacity")
            self.assertEqual(self.book.request("start_workflow", payload), accepted)

    def test_expired_receipt_is_pruned_without_releasing_its_key_for_admission(self):
        payload = self.request_payload()
        now = 2_000_000_000
        with patch.object(factory_service.time, "time", return_value=now):
            admitted = self.book.request("start_workflow", payload)
        with patch.object(
            factory_service.time,
            "time",
            return_value=now + factory_service._START_RECEIPT_SECONDS,
        ):
            with self.assertRaises(factory_client.FactoryError) as expired:
                self.book.request("start_workflow", payload)
            self.assertEqual(expired.exception.code, "receipt-expired")
            self.book.request("cancel_run", admitted)
            saved = json.loads(self.state.read_bytes())["runs"][0]
            self.assertNotIn("start_receipt", saved)
            with self.assertRaises(factory_client.FactoryError) as tombstoned:
                self.book.request("start_workflow", payload)
            self.assertEqual(tombstoned.exception.code, "receipt-expired")
        self.assertEqual(
            self.book.request("snapshot", {})["runs"][0]["id"], admitted["run_id"]
        )

    def test_pins_and_dispatch_intents_are_durable_before_parallel_turns(self):
        self.start()
        first_observation = threading.Event()
        release = threading.Event()
        test = self

        class ObservedNative(Native):
            def ensure_session(self, session_id, model):
                run = json.loads(test.state.read_bytes())["runs"][0]
                test.assertEqual(
                    (run["pin_state"], run["base"], run["head"]),
                    ("complete", BASE, HEAD),
                )
                step = next(
                    step for step in run["steps"] if step["session_id"] == session_id
                )
                test.assertEqual(step["state"], "creating")
                super().ensure_session(session_id, model)

            def submit(self, session_id, message_id, text):
                run = json.loads(test.state.read_bytes())["runs"][0]
                step = next(
                    step for step in run["steps"] if step["session_id"] == session_id
                )
                test.assertEqual(
                    (step["state"], step["message_id"]), ("submitting", message_id)
                )
                super().submit(session_id, message_id, text)

            def result(self, session_id, message_id, model):
                # The fixture asserts both prompts are already admitted while
                # the first inference still has no result available to us.
                result = super().result(session_id, message_id, model)
                first_observation.set()
                test.assertTrue(release.wait(3))
                return result

        native = ObservedNative()
        with ThreadPoolExecutor(max_workers=1) as pool:
            work = pool.submit(self.drive, native)
            try:
                self.assertTrue(first_observation.wait(3))
                self.assertEqual(
                    self.stages(),
                    {
                        "pin-diff": ("complete", []),
                        "coder": ("running", ["pin-diff"]),
                        "reviewer": ("running", ["pin-diff"]),
                        "collect-findings": ("queued", ["coder", "reviewer"]),
                    },
                )
            finally:
                release.set()
            work.result(timeout=3)
        self.assertEqual(
            self.stages()["collect-findings"], ("complete", ["coder", "reviewer"])
        )

    def test_uncertain_submission_does_not_prevent_verified_sibling_or_replay(self):
        queued = self.start()
        test = self
        coder = self.book.data["runs"][0]["steps"][0]["session_id"]

        class LostAdmission(Native):
            def submit(self, session_id, message_id, text):
                super().submit(session_id, message_id, text)
                if session_id == coder:
                    raise factory_native.NativeError("submit", uncertain=True)

            def result(self, session_id, message_id, model):
                test.assertNotEqual(session_id, coder)
                return super().result(session_id, message_id, model)

        native = LostAdmission()
        self.drive(native)
        self.assertEqual(self.stages()["coder"][0], "uncertain")
        self.assertEqual(self.stages()["reviewer"][0], "complete")
        self.assertEqual(self.stages()["collect-findings"][0], "blocked")
        self.assertEqual(
            self.book.request("snapshot", {})["runs"][0]["reason"], "admission"
        )
        self.book = factory_service._RunBook(self.fd, WORKSPACE)
        target = self.book.request("finding_target", {**queued, "role": "reviewer"})
        self.assertEqual(target["model"], MODELS["reviewer"])

        class ReadOnlyRecovery(Native):
            def ensure_session(self, *_):
                raise AssertionError("reconciliation opened a session")

            def submit(self, *_):
                raise AssertionError("reconciliation replayed a prompt")

            def result(self, session_id, message_id, model):
                test.assertEqual(
                    (session_id, message_id, model),
                    (coder, native.submitted[coder][0], MODELS["coder"]),
                )
                return self.answer

        recovery = ReadOnlyRecovery()
        for answer, state in (
            (None, "blocked"),
            ("verified native result", "complete"),
        ):
            self.book.request("reconcile_run", queued)
            recovery.answer = answer
            self.drive(recovery)
            self.assertEqual(self.stages()["collect-findings"][0], state)

    def test_crash_after_final_step_save_joins_verified_failure_and_success(self):
        self.start()
        coder = self.book.data["runs"][0]["steps"][0]["session_id"]

        class FailedTurn(Native):
            def result(self, session_id, message_id, model):
                text = super().result(session_id, message_id, model)
                if session_id == coder:
                    raise factory_native.NativeError("native-failure")
                return text

        native = FailedTurn()
        with patch.object(
            self.book, "settle", side_effect=RuntimeError("simulated crash")
        ):
            with self.assertRaisesRegex(RuntimeError, "simulated crash"):
                self.drive(native)
        persisted = json.loads(self.state.read_bytes())["runs"][0]
        self.assertEqual(persisted["state"], "running")
        self.assertEqual(
            [step["state"] for step in persisted["steps"]], ["failed", "complete"]
        )
        self.book = factory_service._RunBook(self.fd, WORKSPACE)
        run = self.book.request("snapshot", {})["runs"][0]
        self.assertEqual((run["state"], run["reason"]), ("failed", "outcome"))
        self.assertEqual(self.stages()["collect-findings"][0], "blocked")
        self.assertEqual(len(native.submitted), 2)

    def test_unverified_result_does_not_strand_sibling(self):
        self.start()
        coder = self.book.data["runs"][0]["steps"][0]["session_id"]

        class UnverifiedTurn(Native):
            def result(self, session_id, message_id, model):
                text = super().result(session_id, message_id, model)
                if session_id == coder:
                    raise factory_native.NativeError("result")
                return text

        self.drive(UnverifiedTurn())
        self.assertEqual(self.stages()["coder"][0], "uncertain")
        self.assertEqual(self.stages()["reviewer"][0], "complete")
        self.assertEqual(self.stages()["collect-findings"][0], "blocked")

    def test_owner_loss_keeps_outstanding_turn_uncertain_without_interrupt(self):
        self.start()
        stop = self.stop

        class LostOwner(Native):
            def result(self, session_id, message_id, model):
                text = super().result(session_id, message_id, model)
                stop.set()
                return text

        native = LostOwner()
        self.drive(native)
        self.assertEqual(len(native.inspected), 1)
        self.assertEqual(self.stages()["coder"][0], "complete")
        self.assertEqual(self.stages()["reviewer"][0], "uncertain")

    def test_capture_failure_blocks_both_reviewers_and_the_join(self):
        self.start()

        class FailedCapture(Native):
            def capture(self, *_):
                raise factory_native.NativeError("capture")

        native = FailedCapture()
        self.drive(native)
        self.assertEqual(native.sessions, {})
        self.assertEqual(native.submitted, {})
        self.assertEqual(
            self.stages(),
            {
                "pin-diff": ("failed", []),
                "coder": ("blocked", ["pin-diff"]),
                "reviewer": ("blocked", ["pin-diff"]),
                "collect-findings": ("blocked", ["coder", "reviewer"]),
            },
        )

    def test_legacy_record_without_workflow_metadata_remains_readable(self):
        self.book.request("start_review", {"base": "main", "head": "HEAD"})
        self.drive(Native())
        previous = json.loads(self.state.read_bytes())
        for field in ("workflow", "workflow_version", "pin_state"):
            previous["runs"][0].pop(field)
        self.state.write_text(json.dumps(previous))
        self.book = factory_service._RunBook(self.fd, WORKSPACE)
        row = self.book.request("snapshot", {})["runs"][0]
        self.assertEqual((row["workflow"], row["state"]), ("diff-review", "complete"))
        self.assertEqual(
            self.book.request("finding_target", {"run_id": row["id"], "role": "coder"})[
                "model"
            ],
            MODELS["coder"],
        )
        self.assertNotIn("stages", row)

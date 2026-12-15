"""Host-review state machine tests; no engines, filesystem, or secrets."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, replace
import json
from threading import Event
import unittest
from unittest.mock import Mock, patch

from oc_box import web_manager_operations as ops


@dataclass(frozen=True)
class SyntheticPlan:
    revision: int
    private_label: str


class OperationCoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.scope = ops.Scope("workspace", "manager-session", "generation")
        self.operation = ops.Operation.WORKSPACE_BACKUP
        self.plan = SyntheticPlan(1, "PRIVATE-HOST-PLAN")
        self.payload = object()
        self.prepare = Mock(return_value=self.plan)
        self.execute = Mock(return_value=ops.Outcome.COMPLETED)
        self.reset_coordinator()

    def reset_coordinator(self, scope=None):
        self.coordinator = ops.OperationCoordinator(
            self.scope if scope is None else scope,
            operations=frozenset({self.operation}),
            prepare=self.prepare,
            execute=self.execute,
        )

    def request(self):
        receipt = self.coordinator.request(self.scope, self.operation)
        self.assertRegex(receipt, r"^[0-9a-f]{48}$")
        return receipt

    def review(self, receipt=None):
        receipt = self.request() if receipt is None else receipt
        review = self.coordinator.review(self.scope, receipt)
        self.assertIs(review.plan, self.plan)
        return receipt, review

    def verified(self, plan):
        return ops.RevalidatedPlan(plan, self.payload)

    def test_receipt_only_and_all_three_scope_fields_are_required(self):
        receipt = self.request()
        self.assertNotEqual(receipt, self.request())
        self.assertEqual(
            self.coordinator.status(self.scope, receipt),
            ops.Status(ops.State.WAITING, None),
        )
        for field in ("workspace", "manager_session", "generation"):
            with self.subTest(field=field):
                other = replace(self.scope, **{field: "different"})
                self.assertIsNone(self.coordinator.request(other, self.operation))
                self.assertIsNone(self.coordinator.status(other, receipt))
                self.assertIsNone(self.coordinator.review(other, receipt))
                self.assertIsNone(self.coordinator.cancel(other, receipt))
        self.assertIsNone(self.coordinator.status(asdict(self.scope), receipt))
        for malformed in (None, {}, "a" * 47, "Z" * 48, "a" * 49, "0" * 48):
            self.assertIsNone(self.coordinator.status(self.scope, malformed))
        for invalid in (self.operation.value, ops.Operation.SESSION_DELETE_TREE, {}):
            self.assertIsNone(self.coordinator.request(self.scope, invalid))
        self.assertEqual(
            self.coordinator.status(self.scope, receipt).state, ops.State.WAITING
        )
        self.prepare.assert_not_called()
        self.execute.assert_not_called()

    def test_exact_local_review_is_consumed_and_browser_sees_fixed_fields(self):
        receipt, review = self.review()
        self.prepare.assert_called_once_with(self.scope, self.operation)
        self.assertEqual(
            self.coordinator.status(self.scope, receipt).state, ops.State.REVIEWING
        )
        self.assertIsNone(self.coordinator.review(self.scope, receipt))
        self.assertNotIn(self.plan.private_label, repr(review))
        revalidate = Mock(side_effect=self.verified)
        # A copy with the exact same plan is not the issued review.
        self.assertIsNone(
            self.coordinator.confirm_and_dispatch(
                replace(review), revalidate=revalidate
            )
        )
        # Nor is a receipt itself a host review or confirmation capability.
        self.assertIsNone(
            self.coordinator.confirm_and_dispatch(receipt, revalidate=revalidate)
        )
        revalidate.assert_not_called()
        self.execute.assert_not_called()

        result = self.coordinator.confirm_and_dispatch(review, revalidate=revalidate)
        revalidate.assert_called_once_with(self.plan)
        self.assertIs(revalidate.call_args.args[0], self.plan)
        self.assertEqual(self.execute.call_count, 1)
        self.assertEqual(
            self.execute.call_args.args[:3], (self.scope, self.operation, self.payload)
        )
        self.assertEqual(result, self.coordinator.status(self.scope, receipt))
        self.assertEqual(
            json.loads(json.dumps(asdict(result))),
            {"state": "completed", "stage": None},
        )
        self.assertIsNone(
            self.coordinator.confirm_and_dispatch(review, revalidate=revalidate)
        )
        self.assertEqual(revalidate.call_count, 1)
        self.assertEqual(self.execute.call_count, 1)

    def test_pre_dispatch_failures_are_safe_single_use_refusals(self):
        for answer in (
            None,
            False,
            "PRIVATE-DIAGNOSTIC",
            RuntimeError("PRIVATE-ERROR"),
            ops.RevalidatedPlan(replace(self.plan), self.payload),
        ):
            with self.subTest(answer_type=type(answer).__name__):
                receipt, review = self.review()
                verifier = (
                    Mock(side_effect=answer)
                    if isinstance(answer, Exception)
                    else Mock(return_value=answer)
                )
                self.assertEqual(
                    self.coordinator.confirm_and_dispatch(review, revalidate=verifier),
                    ops.Status(ops.State.REFUSED, None),
                )
                self.assertEqual(
                    self.coordinator.status(self.scope, receipt).state,
                    ops.State.REFUSED,
                )
                self.assertIsNone(
                    self.coordinator.confirm_and_dispatch(
                        review, revalidate=self.verified
                    )
                )
                self.assertIsNone(self.coordinator.review(self.scope, receipt))
        self.execute.assert_not_called()

    def test_host_plan_creation_failure_never_dispatches(self):
        for failure in (None, RuntimeError("PRIVATE-PLAN-ERROR")):
            with self.subTest(failure=failure is not None):
                self.prepare.return_value = None
                self.prepare.side_effect = failure
                receipt = self.request()
                self.assertIsNone(self.coordinator.review(self.scope, receipt))
                self.assertEqual(
                    self.coordinator.status(self.scope, receipt),
                    ops.Status(ops.State.REFUSED, None),
                )
        self.execute.assert_not_called()

    def test_cancel_before_review_and_after_review_cannot_dispatch(self):
        unopened = self.request()
        self.assertEqual(
            self.coordinator.cancel(self.scope, unopened).state, ops.State.CANCELLED
        )
        self.assertIsNone(self.coordinator.review(self.scope, unopened))
        self.prepare.assert_not_called()
        receipt, review = self.review()
        self.assertEqual(
            self.coordinator.cancel(self.scope, receipt).state, ops.State.CANCELLED
        )
        verifier = Mock(side_effect=self.verified)
        self.assertIsNone(
            self.coordinator.confirm_and_dispatch(review, revalidate=verifier)
        )
        verifier.assert_not_called()
        self.execute.assert_not_called()
        self.review()  # The cancelled display no longer occupies the host review slot.

    def test_cancel_during_local_confirmation_prevents_dispatch(self):
        receipt, review = self.review()
        queued = self.request()
        entered, release = Event(), Event()

        def revalidate(plan):
            entered.set()
            return self.verified(plan) if release.wait(5) else None

        with ThreadPoolExecutor(max_workers=1) as pool:
            finishing = pool.submit(
                self.coordinator.confirm_and_dispatch, review, revalidate=revalidate
            )
            try:
                self.assertTrue(entered.wait(5))
                self.assertIsNone(
                    self.coordinator.confirm_and_dispatch(
                        review, revalidate=self.verified
                    )
                )
                self.assertEqual(
                    self.coordinator.cancel(self.scope, receipt).state,
                    ops.State.CANCELLED,
                )
                # Until the in-flight callback returns it still owns the slot.
                self.assertIsNone(self.coordinator.review(self.scope, queued))
            finally:
                release.set()
            self.assertEqual(finishing.result(5).state, ops.State.CANCELLED)
        self.execute.assert_not_called()
        self.review(queued)

    def test_cancel_during_plan_creation_prevents_local_review(self):
        receipt = self.request()
        queued = self.request()
        entered, release = Event(), Event()

        def prepare(scope, operation):
            entered.set()
            return self.plan if release.wait(5) else None

        self.prepare.side_effect = prepare
        with ThreadPoolExecutor(max_workers=1) as pool:
            preparing = pool.submit(self.coordinator.review, self.scope, receipt)
            try:
                self.assertTrue(entered.wait(5))
                self.assertEqual(
                    self.coordinator.cancel(self.scope, receipt).state,
                    ops.State.CANCELLED,
                )
                self.assertIsNone(self.coordinator.review(self.scope, queued))
            finally:
                release.set()
            self.assertIsNone(preparing.result(5))
        self.execute.assert_not_called()
        self.review(queued)

    def test_revocation_during_confirmation_and_generation_replacement(self):
        receipt, review = self.review()
        old = self.coordinator

        def revalidate(plan):
            old.revoke()
            return self.verified(plan)

        self.assertEqual(
            old.confirm_and_dispatch(review, revalidate=revalidate).state,
            ops.State.CANCELLED,
        )
        self.assertIsNone(old.status(self.scope, receipt))
        self.assertIsNone(old.cancel(self.scope, receipt))
        self.assertIsNone(old.request(self.scope, self.operation))
        replacement = replace(self.scope, generation="next-generation")
        self.reset_coordinator(replacement)
        self.assertIsNone(self.coordinator.status(replacement, receipt))
        self.assertIsNone(
            self.coordinator.confirm_and_dispatch(review, revalidate=self.verified)
        )
        self.execute.assert_not_called()

    @patch.object(ops, "monotonic", return_value=100)
    def test_dispatch_cannot_be_cancelled_and_reports_only_latest_known_stage(
        self, clock
    ):
        entered, release = Event(), Event()
        reporters = []

        def execute(scope, operation, payload, report):
            reporters.append(report)
            report(ops.Stage.PREPARING)
            report(ops.Stage.VERIFYING)
            report({"stage": "/private/path", "message": "PRIVATE-WORKER-TEXT"})
            report(ops.Stage.CLEANUP.value)
            entered.set()
            return ops.Outcome.COMPLETED if release.wait(5) else ops.Outcome.UNCERTAIN

        self.execute.side_effect = execute
        receipt, review = self.review()
        queued = self.request()
        with ThreadPoolExecutor(max_workers=1) as pool:
            finishing = pool.submit(
                self.coordinator.confirm_and_dispatch, review, revalidate=self.verified
            )
            try:
                self.assertTrue(entered.wait(5))
                running = ops.Status(ops.State.RUNNING, ops.Stage.VERIFYING)
                self.assertEqual(self.coordinator.status(self.scope, receipt), running)
                self.assertEqual(self.coordinator.cancel(self.scope, receipt), running)
                self.assertIsNone(self.coordinator.review(self.scope, queued))
                clock.return_value += ops.REVIEW_SECONDS + ops.RESULT_SECONDS
                self.assertEqual(self.coordinator.status(self.scope, receipt), running)
                self.coordinator.revoke()
                self.assertIsNone(self.coordinator.status(self.scope, receipt))
            finally:
                release.set()
            status = finishing.result(5)
        reporters[0](ops.Stage.CLEANUP)
        self.assertEqual(status, ops.Status(ops.State.COMPLETED, ops.Stage.VERIFYING))
        self.execute.assert_called_once()

    def test_lost_worker_result_is_uncertain_and_fences_further_dispatch(self):
        for answer in (
            None,
            0,
            "completed",
            RuntimeError("PRIVATE-WORKER-FAILURE"),
            KeyboardInterrupt(),
            ops.Outcome.UNCERTAIN,
        ):
            with self.subTest(answer_type=type(answer).__name__):
                self.reset_coordinator()
                self.execute.reset_mock(side_effect=True, return_value=True)
                if isinstance(answer, BaseException):
                    self.execute.side_effect = answer
                else:
                    self.execute.return_value = answer
                receipt, review = self.review()
                queued = self.request()
                if isinstance(answer, KeyboardInterrupt):
                    with self.assertRaises(KeyboardInterrupt):
                        self.coordinator.confirm_and_dispatch(
                            review, revalidate=self.verified
                        )
                else:
                    self.coordinator.confirm_and_dispatch(
                        review, revalidate=self.verified
                    )
                self.assertEqual(
                    self.coordinator.status(self.scope, receipt),
                    ops.Status(ops.State.UNCERTAIN, None),
                )
                self.assertIsNone(self.coordinator.request(self.scope, self.operation))
                self.assertEqual(
                    self.coordinator.status(self.scope, queued).state, ops.State.REFUSED
                )
                self.assertIsNone(self.coordinator.review(self.scope, queued))
                self.assertIsNone(
                    self.coordinator.confirm_and_dispatch(
                        review, revalidate=self.verified
                    )
                )
                self.execute.assert_called_once()

    def test_verified_failure_and_refusal_are_not_mislabeled_as_lost_results(self):
        for outcome, state in (
            (ops.Outcome.FAILED, ops.State.FAILED),
            (ops.Outcome.REFUSED, ops.State.REFUSED),
        ):
            with self.subTest(outcome=outcome):
                self.execute.return_value = outcome
                receipt, review = self.review()
                self.assertEqual(
                    self.coordinator.confirm_and_dispatch(
                        review, revalidate=self.verified
                    ).state,
                    state,
                )
                self.assertEqual(
                    self.coordinator.cancel(self.scope, receipt).state, state
                )

    @patch.object(ops, "monotonic", return_value=100)
    def test_expiry_during_revalidation_prevents_dispatch_and_readback_expires(
        self, clock
    ):
        receipt, review = self.review()

        def revalidate(plan):
            clock.return_value += ops.REVIEW_SECONDS
            return self.verified(plan)

        self.assertEqual(
            self.coordinator.confirm_and_dispatch(review, revalidate=revalidate),
            ops.Status(ops.State.EXPIRED, None),
        )
        self.execute.assert_not_called()
        self.assertEqual(
            self.coordinator.status(self.scope, receipt).state, ops.State.EXPIRED
        )
        clock.return_value += ops.RESULT_SECONDS
        self.assertIsNone(self.coordinator.status(self.scope, receipt))

    @patch.object(ops, "monotonic", return_value=100)
    def test_terminal_result_has_bounded_readback_from_completion(self, clock):
        receipt, review = self.review()
        completed = self.coordinator.confirm_and_dispatch(
            review, revalidate=self.verified
        )
        clock.return_value += ops.RESULT_SECONDS - 1
        self.assertEqual(self.coordinator.status(self.scope, receipt), completed)
        clock.return_value += 1
        self.assertIsNone(self.coordinator.status(self.scope, receipt))

    @patch.object(ops, "monotonic", return_value=100)
    def test_capacity_does_not_evict_active_receipts_and_expired_receipts_free_it(
        self, clock
    ):
        receipts = {self.request() for _ in range(ops.MAX_RECEIPTS)}
        self.assertEqual(len(receipts), ops.MAX_RECEIPTS)
        receipt, review = self.review(next(iter(receipts)))
        self.assertIsNone(self.coordinator.request(self.scope, self.operation))
        self.assertEqual(
            self.coordinator.status(self.scope, receipt).state, ops.State.REVIEWING
        )
        clock.return_value += ops.REVIEW_SECONDS + ops.RESULT_SECONDS
        fresh = self.request()
        self.assertNotIn(fresh, receipts)
        self.assertIsNone(self.coordinator.status(self.scope, receipt))
        self.assertIsNone(
            self.coordinator.confirm_and_dispatch(review, revalidate=self.verified)
        )
        self.execute.assert_not_called()


if __name__ == "__main__":
    unittest.main()

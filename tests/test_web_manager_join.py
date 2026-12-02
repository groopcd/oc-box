from dataclasses import FrozenInstanceError, replace
from threading import Event, Thread
import unittest
from unittest.mock import Mock, patch

from oc_box import web_manager_access as access
from oc_box import web_manager_join as join
from oc_box.web_admission import BrowserSession
from oc_box.web_studio_guest import GuestGrant


class JoinTests(unittest.TestCase):
    def setUp(self):
        self.scope = access.ManagerScope(
            "1" * 32,
            "2" * 32,
            "3" * 64,
            "http://127.0.0.1:8123",
            "http://127.0.0.2:8124",
        )
        self.native = join.NativePairing(self.scope, expires_at=180)
        self.browser = GuestGrant(expires_at=190)
        self.owner = Mock(return_value=self.scope)
        self.authenticated_browser = self.browser
        self.observe_browser = Mock(
            side_effect=lambda candidate: (
                self.authenticated_browser
                if candidate is self.authenticated_browser
                else None
            )
        )
        self.verify_pair = Mock(return_value=self.native)
        self.confirm = Mock(side_effect=lambda review, **kwargs: review)
        self.now = 10
        for module in (access, join):
            clock = patch.object(module, "monotonic", lambda: self.now)
            clock.start()
            self.addCleanup(clock.stop)
        self.capabilities = frozenset(
            {access.Capability.STATUS, access.Capability.STORAGE}
        )
        self.join = self.make()

    def make(self, **overrides):
        options = {
            "scope": self.scope,
            "native": self.native,
            "browser": self.browser,
            "capabilities": self.capabilities,
            "observe_owner": self.owner,
            "observe_browser": self.observe_browser,
            "verify_pairing": self.verify_pair,
            "confirm_local": self.confirm,
        }
        return join.ManagerJoin(**(options | overrides))

    def request(self, **overrides):
        return self.join.request_review(
            **({"native": self.native, "origin": self.scope.native_origin} | overrides)
        )

    def redeem(self, **overrides):
        return self.join.redeem(
            **(
                {"browser": self.browser, "origin": self.scope.manager_origin}
                | overrides
            )
        )

    def require(self, redeemed, **overrides):
        return redeemed.access.require(
            redeemed.grant,
            **(
                {
                    "browser": self.browser,
                    "origin": self.scope.manager_origin,
                    "capability": access.Capability.STATUS,
                }
                | overrides
            ),
        )

    def request_and_review(self):
        self.assertIs(self.request(), True)
        review = self.join.take_review()
        self.assertIs(type(review), join.LocalReview)
        return review

    def test_exact_native_request_foreground_review_and_isolated_redemption(self):
        self.assertIsNone(self.join.take_review())
        self.assertIsNone(self.redeem())
        review = self.request_and_review()
        self.confirm.assert_not_called()
        self.assertIsNone(self.join.take_review())
        self.assertIsNone(self.redeem())
        self.assertFalse(self.request())
        self.assertIs(review.scope, self.scope)
        self.assertIs(review.capabilities, self.capabilities)
        self.assertEqual(review.expires_at, self.now + join.REVIEW_SECONDS)
        with self.assertRaises(FrozenInstanceError):
            review.capabilities = frozenset()
        self.assertFalse(self.join.approve(replace(review)))
        self.confirm.assert_not_called()
        self.assertTrue(self.join.approve(review))
        self.assertFalse(self.join.approve(review))
        args, kwargs = self.confirm.call_args
        self.assertEqual(args, (review,))
        self.assertEqual(kwargs["deadline"], review.expires_at)
        self.assertFalse(kwargs["cancelled"]())
        self.assertEqual(self.verify_pair.call_count, 2)

        redeemed = self.redeem()
        self.assertIs(type(redeemed), join.ManagerRedemption)
        self.assertIs(redeemed.grant.scope, self.scope)
        self.assertIs(redeemed.grant.browser, self.browser)
        self.assertEqual(redeemed.grant.capabilities, self.capabilities)
        self.assertEqual(self.verify_pair.call_count, 3)
        for args, kwargs in self.verify_pair.call_args_list:
            self.assertEqual(args, (self.scope, self.native, self.browser))
            self.assertLessEqual(kwargs["deadline"], self.now + 5)
        self.assertIs(self.require(redeemed), self.scope)
        self.assertIsNone(self.redeem())
        self.assertFalse(self.request())
        with self.assertRaises(access.ManagerAccessError):
            self.require(redeemed, capability=access.Capability.TERMINAL_CONTROL)
        with self.assertRaises(access.ManagerAccessError):
            self.require(redeemed, origin=self.scope.native_origin)

    def test_wrong_origins_and_forged_objects_never_reach_probes(self):
        for overrides in (
            {"origin": self.scope.manager_origin},
            {"origin": "http://127.0.0.1:8124"},
            {"origin": self.scope.native_origin + "/"},
            {"origin": None},
            {"native": replace(self.native)},
            {"native": BrowserSession("forged", 190, "private-value")},
        ):
            with self.subTest(overrides=overrides):
                self.assertFalse(self.request(**overrides))
        self.verify_pair.assert_not_called()
        self.owner.assert_not_called()
        self.assertTrue(self.join.approve(self.request_and_review()))
        self.owner.reset_mock()
        self.verify_pair.reset_mock()
        for overrides in (
            {"browser": replace(self.browser)},
            {"browser": BrowserSession("forged", 190, "private-value")},
            {"origin": self.scope.native_origin},
            {"origin": "http://127.0.0.2:8125"},
            {"origin": self.scope.manager_origin + "/"},
        ):
            with self.subTest(overrides=overrides):
                self.assertIsNone(self.redeem(**overrides))
        self.verify_pair.assert_not_called()
        self.owner.assert_not_called()
        self.assertIsNotNone(self.redeem())

    def test_native_link_loss_after_redemption_revokes_manager_reads(self):
        self.assertTrue(self.join.approve(self.request_and_review()))
        redemption = self.redeem()
        self.assertIs(self.require(redemption), self.scope)
        self.verify_pair.return_value = None
        with self.assertRaises(access.ManagerAccessError):
            self.require(redemption)
        self.verify_pair.return_value = self.native
        with self.assertRaises(access.ManagerAccessError):
            self.require(redemption)

    def test_native_pairing_expiry_precedes_manager_browser_expiry(self):
        self.assertTrue(self.join.approve(self.request_and_review()))
        redemption = self.redeem()
        self.now = self.native.expires_at
        self.verify_pair.reset_mock()
        with self.assertRaises(access.ManagerAccessError):
            self.require(redemption)
        self.verify_pair.assert_not_called()

    def test_construction_rejects_rebinding_reflexive_input_and_wider_capabilities(
        self,
    ):
        for overrides in (
            {},
            {"scope": replace(self.scope)},
            {
                "browser": BrowserSession(
                    "forged", 190, "private-value", "native-cookie"
                )
            },
            {"browser": GuestGrant(True)},
            {"capabilities": {"status"}},
            {"capabilities": frozenset({access.Capability.WORKSPACE_REMOVE})},
            {"capabilities": frozenset({access.Capability.TERMINAL_CONTROL})},
            {"capabilities": frozenset()},
            {"verify_pairing": None},
            {"confirm_local": True},
        ):
            with (
                self.subTest(overrides=overrides),
                self.assertRaises(access.ManagerAccessError) as error,
            ):
                self.make(**overrides)
            self.assertNotIn("private-value", str(error.exception))
            self.assertNotIn("native-cookie", str(error.exception))
        for expiry in (True, float("inf"), float("nan"), -1, "100"):
            with (
                self.subTest(expiry=expiry),
                self.assertRaises(access.ManagerAccessError),
            ):
                join.NativePairing(self.scope, expires_at=expiry)

    def test_native_proof_must_be_fresh_and_return_the_original_identity(self):
        for proof in (
            None,
            True,
            replace(self.native),
            ValueError("private diagnostic"),
        ):
            with self.subTest(proof=proof):
                native = replace(self.native)
                self.verify_pair.reset_mock()
                if isinstance(proof, Exception):
                    self.verify_pair.side_effect = proof
                else:
                    self.verify_pair.side_effect = None
                    self.verify_pair.return_value = proof
                self.join = self.make(native=native)
                self.assertFalse(self.request(native=native))
                self.assertIsNone(self.join.take_review())
                self.assertFalse(self.request(native=native))
                self.verify_pair.assert_called_once()

        native = replace(self.native)
        self.join = self.make(native=native)

        def late_proof(*args, deadline, cancelled):
            self.assertFalse(cancelled())
            self.now = deadline
            return native

        self.verify_pair.side_effect = late_proof
        self.assertFalse(self.request(native=native))
        self.assertIsNone(self.join.take_review())

    def test_no_manager_access_approval_without_fresh_rechecks_after_local_confirmation(
        self,
    ):
        for changed in (
            "generation",
            "equal-owner",
            "browser",
            "pair",
            "refused",
            "copy",
            "late",
        ):
            with self.subTest(changed=changed):
                native = replace(self.native)
                self.now = 10
                self.owner.return_value = self.scope
                self.authenticated_browser = self.browser
                self.verify_pair.return_value = native
                self.join = self.make(native=native)
                self.assertTrue(self.request(native=native))
                review = self.join.take_review()

                def decide(displayed, *, deadline, cancelled):
                    self.assertIs(displayed, review)
                    if changed == "generation":
                        self.owner.return_value = replace(
                            self.scope, owner_generation="9" * 32
                        )
                    elif changed == "equal-owner":
                        self.owner.return_value = replace(self.scope)
                    elif changed == "browser":
                        self.authenticated_browser = replace(self.browser)
                    elif changed == "pair":
                        self.verify_pair.return_value = None
                    elif changed == "refused":
                        return None
                    elif changed == "copy":
                        return replace(review)
                    else:
                        self.now = deadline
                    return review

                self.confirm.side_effect = decide
                with patch.object(access.ManagerAccess, "approve") as approve:
                    self.assertFalse(self.join.approve(review))
                    approve.assert_not_called()
                self.assertIsNone(self.redeem())
                self.assertFalse(self.join.approve(review))
                self.assertFalse(self.request(native=native))

    def test_loss_observed_inside_the_native_recheck_prevents_manager_access_approval(
        self,
    ):
        review = self.request_and_review()

        def generation_switched(*args, **kwargs):
            self.owner.return_value = replace(self.scope, owner_generation="9" * 32)
            return self.native

        self.verify_pair.side_effect = generation_switched
        with patch.object(access.ManagerAccess, "approve") as approve:
            self.assertFalse(self.join.approve(review))
            approve.assert_not_called()
        self.assertIsNone(self.redeem())

    def test_expiry_counts_from_request_and_never_extends_past_either_identity(self):
        for native_time, browser_time, expected in (
            (180, 190, 70),
            (11, 190, 11),
            (180, 12, 12),
        ):
            with self.subTest(native=native_time, browser=browser_time):
                self.now = 10
                native = join.NativePairing(self.scope, expires_at=native_time)
                browser = self.authenticated_browser = GuestGrant(
                    expires_at=browser_time
                )
                self.verify_pair.return_value = native
                self.join = self.make(native=native, browser=browser)
                self.assertTrue(self.request(native=native))
                review = self.join.take_review()
                self.assertEqual(review.expires_at, expected)
                self.assertTrue(self.join.approve(review))
                self.now = expected
                self.join.expire()
                self.assertIsNone(self.redeem(browser=browser))
                self.assertFalse(self.join.cancel())
                self.assertFalse(self.request(native=native))

    def test_pending_expiry_never_enters_local_prompt(self):
        review = self.request_and_review()
        self.now = review.expires_at
        self.assertFalse(self.join.approve(review))
        self.confirm.assert_not_called()
        self.assertIsNone(self.redeem())

    def test_pairing_revocation_between_approval_and_redeem_burns_grant(self):
        self.assertTrue(self.join.approve(self.request_and_review()))
        self.verify_pair.return_value = None
        self.assertIsNone(self.redeem())
        self.verify_pair.return_value = self.native
        self.assertIsNone(self.redeem())

    def test_host_close_revokes_redeemed_grant_without_claiming_cleanup(self):
        self.assertTrue(self.join.approve(self.request_and_review()))
        redeemed = self.redeem()
        self.assertIs(self.require(redeemed), self.scope)
        self.assertFalse(self.join.cancel())
        self.join.close()
        self.join.close()
        with self.assertRaises(access.ManagerAccessError):
            self.require(redeemed)
        self.assertFalse(self.request())
        self.assertIsNone(self.redeem())

    def test_interrupted_foreground_does_not_leave_an_approvable_review(self):
        review = self.request_and_review()
        self.confirm.side_effect = KeyboardInterrupt
        with patch.object(access.ManagerAccess, "approve") as approve:
            with self.assertRaises(KeyboardInterrupt):
                self.join.approve(review)
            approve.assert_not_called()
        self.assertFalse(self.join.approve(review))
        self.assertIsNone(self.redeem())

    def test_cancel_during_foreground_approval_never_calls_manager_access(self):
        review = self.request_and_review()
        entered, release = Event(), Event()
        result = []
        cancellation_seen = []

        def confirm(displayed, *, deadline, cancelled):
            entered.set()
            if not release.wait(5):
                raise TimeoutError
            cancellation_seen.append(cancelled())
            return displayed

        self.confirm.side_effect = confirm
        worker = Thread(
            target=lambda: result.append(self.join.approve(review)), daemon=True
        )
        with patch.object(access.ManagerAccess, "approve") as approve:
            worker.start()
            try:
                self.assertTrue(entered.wait(5))
                self.assertFalse(self.join.approve(review))
                self.assertTrue(self.join.cancel())
                self.assertFalse(self.join.cancel())
            finally:
                release.set()
                worker.join(5)
            approve.assert_not_called()
        self.assertFalse(worker.is_alive())
        self.assertEqual(cancellation_seen, [True])
        self.assertEqual(result, [False])
        self.assertIsNone(self.redeem())

    def test_cancel_while_manager_access_is_observing_fences_grant_insertion(self):
        review = self.request_and_review()
        entered, release = Event(), Event()
        result = []
        original_observer = self.owner.return_value
        original_approve = access.ManagerAccess.approve

        def owner_check():
            entered.set()
            if not release.wait(5):
                raise TimeoutError
            return original_observer

        def approve_with_pause(registry, browser, capabilities):
            self.owner.side_effect = owner_check
            return original_approve(registry, browser, capabilities)

        worker = Thread(
            target=lambda: result.append(self.join.approve(review)), daemon=True
        )
        with patch.object(access.ManagerAccess, "approve", approve_with_pause):
            worker.start()
            try:
                self.assertTrue(entered.wait(5))
                self.assertTrue(self.join.cancel())
                self.assertIsNone(self.redeem())
            finally:
                release.set()
                worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(result, [False])
        self.assertIsNone(self.redeem())

    def test_redeem_is_single_flight_and_teardown_wins_during_reverification(self):
        self.assertTrue(self.join.approve(self.request_and_review()))
        entered, release = Event(), Event()
        result = []
        cancellation_seen = []

        def verify(*args, deadline, cancelled):
            entered.set()
            if not release.wait(5):
                raise TimeoutError
            cancellation_seen.append(cancelled())
            return self.native

        self.verify_pair.side_effect = verify
        worker = Thread(target=lambda: result.append(self.redeem()), daemon=True)
        worker.start()
        try:
            self.assertTrue(entered.wait(5))
            self.assertIsNone(self.redeem())
            self.join.close()
        finally:
            release.set()
            worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(cancellation_seen, [True])
        self.assertEqual(result, [None])
        self.assertIsNone(self.redeem())

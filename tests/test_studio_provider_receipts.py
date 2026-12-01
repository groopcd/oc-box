"""Fixture receipt assertions with in-memory doubles only."""

from dataclasses import replace
from threading import current_thread
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tools.studio_installed_fixture import native_send_witness as native
from tools.studio_installed_fixture import provider_receipts as receipts


_ADMISSION = "a" * 64
_ROOT = receipts.provider.GUEST_SESSION
_CHAT = native._attempt(
    "primary", "chat", (receipts.provider.SEND_TEXT, receipts.provider.REPLY_TEXT)
)
_ORIGINAL = native._attempt(
    "primary_original_open_code",
    "original_open_code",
    ("Synthetic original prompt", "Synthetic original reply"),
)
_REPEAT = native._attempt(
    "repeat", "chat", ("Synthetic repeat prompt", "Synthetic repeat reply")
)


def _request(rows):
    return {
        "model": receipts.provider.MODEL,
        "stream": True,
        "messages": [{"role": role, "content": text} for role, text in rows],
    }


def _owner_identity():
    return receipts.GuestOwnerIdentity(
        "1" * 32,
        "2" * 32,
        "3" * 64,
        "synthetic-start",
        "http://127.0.0.1:42",
        32,
        "2.4.1",
    )


def _no_process():
    child = object.__new__(receipts.Popen)
    child._child_created = False
    return child


class RequestPlanCases(unittest.TestCase):
    def test_exact_prior_transcripts_and_noninterchangeable_roles(self):
        chat, original = receipts._request_plans(_ROOT, (_CHAT, _ORIGINAL))
        (repeat,) = receipts._request_plans(_ROOT, (_REPEAT,), (_CHAT, _ORIGINAL))
        seed = (("user", "SYNTHETIC_" + _ROOT),)
        self.assertEqual(chat.transcript, seed + (("user", _CHAT.prompt),))
        self.assertEqual(
            original.transcript,
            chat.transcript + (("assistant", _CHAT.reply), ("user", _ORIGINAL.prompt)),
        )
        self.assertEqual(
            repeat.transcript,
            original.transcript
            + (("assistant", _ORIGINAL.reply), ("user", _REPEAT.prompt)),
        )
        plans = (chat, original, repeat)
        digests = {plan.check_request(_request(plan.transcript)) for plan in plans}
        self.assertEqual(len(digests), 3)
        for plan in plans:
            wrong_prior = (("user", "SYNTHETIC_ses_wrong"), *plan.transcript[1:])
            for value in (
                _request(wrong_prior),
                _request(plan.transcript[:-1]),
                _request(plan.transcript + (plan.transcript[-1],)),
                _request(
                    (plan.transcript[0], ("system", "unexpected"), *plan.transcript[1:])
                ),
                {**_request(plan.transcript), "stream": False},
            ):
                with (
                    self.subTest(role=plan.role),
                    self.assertRaises(receipts.ProviderEvidenceRefused),
                ):
                    plan.check_request(value)
        self.assertTrue(chat._v1_matches())
        self.assertFalse(original._v1_matches())
        self.assertFalse(repeat._v1_matches())

    def test_typed_handoff_cannot_transfer_to_another_child_owner_slot_or_admission(
        self,
    ):
        _, plan = receipts._request_plans(_ROOT, (_CHAT, _ORIGINAL))
        child, owner = _no_process(), _owner_identity()
        proof = receipts.RoleRequestWitness(
            child,
            owner,
            _ADMISSION,
            plan.role,
            _ROOT,
            plan.check_request(_request(plan.transcript)),
            receipts._digest_text(plan.reply),
        )
        binding = dict(child=child, owner=owner, admission_sha256=_ADMISSION)
        plan.check_witness(proof, **binding)
        for field, altered in (
            ("child", _no_process()),
            ("owner", _owner_identity()),
            ("admission_sha256", "b" * 64),
            ("role", "primary"),
            ("root", "ses_other"),
            ("request_sha256", "c" * 64),
            ("reply_sha256", "d" * 64),
        ):
            with (
                self.subTest(field=field),
                self.assertRaises(receipts.ProviderEvidenceRefused),
            ):
                plan.check_witness(replace(proof, **{field: altered}), **binding)


class PreparedReceiptCases(unittest.TestCase):
    def setUp(self):
        self.identity = _owner_identity()
        self.held = SimpleNamespace(identity=self.identity, _producer=SimpleNamespace())
        self.witness = object.__new__(native.PreparedSendWitness)
        self.witness._root, self.witness._plan = _ROOT, (_CHAT, _ORIGINAL)
        self.witness._live = lambda: True
        self.witness._run = SimpleNamespace(owner=self.held)
        self.witness._lease = SimpleNamespace(identity=self.identity)
        self.witness.verify_send = Mock(return_value=True)
        self.witness._busy = False
        self.witness._receipts = {}
        self.settled = (
            native.NativeReceipt(
                "primary",
                "e" * 64,
                native._Turn(
                    receipts._digest_text(_ROOT),
                    "e" * 64,
                    "f" * 64,
                    receipts._digest_text(_CHAT.prompt),
                    receipts._digest_text(_CHAT.reply),
                ),
            ),
            None,
            None,
        )
        self.series = receipts.ProviderSequence(
            self.witness, browser="brave", admission_sha256=_ADMISSION
        )

    def handoff(self, slot):
        driver = object.__new__(receipts.GuestProviderDriver)
        driver._child = _no_process()
        driver._deadline = monotonic() + 10
        driver._stamps, driver._pid = ((4, 1, 21), (5, 1, 22)), 42
        driver._cleanup_confirmed = False
        attempt = object.__new__(receipts.GuestProviderAttempt)
        claim = object()
        self.held._producer._fixture_provider_attempt = claim
        attempt._prepared_claim = (self.held, claim)
        attempt._thread, attempt._owner = current_thread(), self.identity
        attempt._spent, attempt._lost = True, False
        attempt._driver, attempt._verify_send = driver, slot.verify_send
        return attempt, driver

    def test_receipt_requires_driver_completion_before_next_role(self):
        for reaped in (False, True):
            with self.subTest(reaped=reaped):
                self.setUp()
                slot = self.series.reserve("primary")
                slot.require_v1()
                attempt, driver = self.handoff(slot)

                def finish():
                    self.assertFalse(
                        slot.verify_send(_owner_identity(), driver._deadline)
                    )
                    self.assertTrue(slot.verify_send(self.identity, driver._deadline))
                    self.assertFalse(slot.verify_send(self.identity, driver._deadline))
                    driver._cleanup_confirmed = reaped

                with (
                    patch.object(
                        receipts.GuestProviderDriver, "__enter__", return_value=driver
                    ),
                    patch.object(
                        receipts.GuestProviderDriver, "__exit__", return_value=False
                    ),
                    patch.object(
                        driver, "ready", return_value=receipts.provider.GUEST_PORT
                    ),
                    patch.object(driver, "finish", side_effect=finish),
                ):
                    if reaped:
                        with slot.use_v1(attempt, driver):
                            self.assertIsNone(slot._receipt)
                            self.witness._receipts["primary"] = self.settled
                            result = slot.finish()
                            self.assertEqual(result.role, "primary")
                            self.assertRegex(result.digest, r"^[0-9a-f]{64}$")
                            self.assertEqual(self.series._receipts, [])
                    else:
                        with self.assertRaises(receipts.ProviderEvidenceRefused):
                            with slot.use_v1(attempt, driver):
                                self.witness._receipts["primary"] = self.settled
                                slot.finish()
                self.witness.verify_send.assert_called_once_with(
                    "primary", self.identity, driver._deadline
                )
                if reaped:
                    original = self.series.reserve("primary_original_open_code")
                    with self.assertRaisesRegex(
                        receipts.ProviderEvidenceRefused, "role-request-abi-unavailable"
                    ):
                        original.require_v1()
                else:
                    self.assertEqual(self.series._receipts, [])
                with self.assertRaises(receipts.ProviderEvidenceRefused):
                    self.series.reserve("primary_original_open_code")

    def test_wrong_prepared_callback_refuses_without_adopting_child(self):
        slot = self.series.reserve("primary")
        attempt, driver = self.handoff(slot)
        attempt._verify_send = lambda *_: True
        with patch.object(receipts.GuestProviderDriver, "__enter__") as enter:
            with self.assertRaisesRegex(
                receipts.ProviderEvidenceRefused, "custody-unverified"
            ):
                with slot.use_v1(attempt, driver):
                    self.fail("unexpected adoption")
            enter.assert_not_called()
        self.assertTrue(self.series._failed)

    def test_cannot_reserve_stock_while_chat_is_pending(self):
        self.series.reserve("primary")
        with self.assertRaisesRegex(
            receipts.ProviderEvidenceRefused, "order-unverified"
        ):
            self.series.reserve("primary_original_open_code")
        self.assertTrue(self.series._failed)

    def test_in_process_repeat_keeps_the_verified_primary_plan(self):
        primary = self.series
        primary._receipts = [
            receipts.ProviderReceipt(stage.role, "a" * 64)
            for stage in primary._witness._plan
        ]
        primary._witness._repeat_claimed = True
        primary._witness._retained = object()
        repeat = object.__new__(native.PreparedSendWitness)
        repeat._plan, repeat._root = (_REPEAT,), _ROOT
        repeat._retained, repeat._repeat_release = primary._witness._retained, None
        repeat._live = lambda: True
        repeat._run = SimpleNamespace(owner=object())
        repeat._lease = SimpleNamespace(identity=_owner_identity())
        repeat._busy, repeat._receipts = False, {}
        series = receipts.ProviderSequence(
            repeat, browser="brave", admission_sha256=_ADMISSION, primary=primary
        )
        self.assertEqual(
            series.reserve("repeat").plan.transcript,
            receipts._request_plans(_ROOT, (_REPEAT,), (_CHAT, _ORIGINAL))[
                0
            ].transcript,
        )

    def test_existing_native_receipt_cannot_be_claimed_after_the_fact(self):
        self.witness._receipts["primary"] = self.settled
        with self.assertRaisesRegex(
            receipts.ProviderEvidenceRefused, "order-unverified"
        ):
            self.series.reserve("primary")

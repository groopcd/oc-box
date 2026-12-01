"""Offline protocol model, not an HTTP adapter or proof of browser behavior."""

from dataclasses import dataclass
from enum import Enum, auto
import secrets
import unittest

from oc_box.web_manager_possession import (
    _frame_commitment,
    _matches,
    _nonce,
    _proof,
    _value,
)


@dataclass(frozen=True, eq=False, repr=False)
class _Allocation:
    """Private host fact; never constructed from what a page says is fresh."""

    manager: str
    native: str
    manager_listener: object
    native_listener: object
    owner: object
    workspace: object
    generation: int


class _Phase(Enum):
    INVITED = auto()
    REGISTERED = auto()
    PINNED = auto()
    PAIRING = auto()
    PAIRED = auto()
    REVIEW = auto()
    APPROVED = auto()
    REDEEMED = auto()
    CLOSED = auto()


@dataclass(frozen=True, eq=False, repr=False)
class _NativeObservation:
    attempt: object
    pair: object


class _SyntheticNative:
    """Stand-in for private observation, not a cookie or browser oracle."""

    def __init__(self):
        self._pair = object()
        self._code = _nonce()
        self.calls = 0
        self.observation = None

    def _redeem(self, code, attempt, *, confirmed):
        self.calls += 1
        if not _matches(self._code, code):
            return None
        self._code = None
        if confirmed:
            self.observation = _NativeObservation(attempt, self._pair)
        return self.observation


@dataclass(frozen=True, eq=False, repr=False)
class _Review:
    allocation: _Allocation
    native: _NativeObservation


class _Possession:
    """Pre-native admission shared by the serialized offline and browser labs.

    ``origin`` stands for separately checked ingress, not a document ID.
    The lab adapter serializes transitions and never returns the attempt
    object to the browser. The browser does not supply the allocation.
    """

    def __init__(self, allocated, observed, clock):
        if type(allocated) is not _Allocation or observed() is not allocated:
            raise ValueError("No current private allocation.")
        self._allocation = allocated
        self._observe = observed
        self._clock = clock
        self._expires = clock() + 30
        self.invite = _nonce()
        self._phase = _Phase.INVITED
        self._key = self._slot = self._commitment = self._binding = None
        self._attempt = None

    def close(self):
        self._phase = _Phase.CLOSED
        self.invite = self._key = self._slot = self._binding = None
        self._commitment = self._attempt = None

    def _at(self, phase):
        if self._clock() >= self._expires or self._observe() is not self._allocation:
            self.close()
        return self._phase is phase

    def begin(self, origin, invite, key):
        if (
            not self._at(_Phase.INVITED)
            or origin != self._allocation.manager
            or not _matches(self.invite, invite)
            or not _value(key)
        ):
            return None
        # Consume the fragment invitation and register this verifier together.
        # The host cannot tell which tab got a copy of the unused link first.
        self.invite = None
        self._key = key
        self._slot = _nonce()
        self._phase = _Phase.REGISTERED
        return self._slot

    def pin(self, origin, slot, commitment, proof):
        if (
            not self._at(_Phase.REGISTERED)
            or origin != self._allocation.manager
            or not _matches(self._slot, slot)
            or not _value(commitment)
            or not _matches(_proof(self._key, b"pin", slot, commitment), proof)
        ):
            return None
        self._commitment = commitment
        # Copyable ID, scoped by this private record, not a bearer grant.
        self._binding = _nonce()
        self._phase = _Phase.PINNED
        return self._binding

    def bootstrap_slot(self):
        if self._at(_Phase.REGISTERED) or self._at(_Phase.PINNED):
            return self._slot
        return None

    def start_native(self, origin, binding, opening):
        if (
            not self._at(_Phase.PINNED)
            or origin != self._allocation.native
            or not _matches(self._binding, binding)
            or not _value(opening)
            or not _matches(self._commitment, _frame_commitment(self._slot, opening))
        ):
            return None
        self._commitment = None
        self._attempt = object()
        self._phase = _Phase.PAIRING
        return self._attempt

    def native_current(self, attempt):
        return (
            self._at(_Phase.PAIRING)
            and attempt is not None
            and attempt is self._attempt
        )


class _Handoff(_Possession):
    """Offline-only synthetic native completion and independent local review."""

    def __init__(self, allocated, observed, clock, native):
        super().__init__(allocated, observed, clock)
        self._native = native
        self._pair = native._pair
        self._code = native._code
        self._observation = self._review = self._challenge = None

    def close(self):
        super().close()
        self._code = self._observation = self._review = self._challenge = None

    def finish_native(self, observation):
        """Host relay only, after the exact admitted exchange; no cookie input."""
        if not self._at(_Phase.PAIRING):
            return False
        self._code = None
        if (
            type(observation) is not _NativeObservation
            or observation is not self._native.observation
            or observation.attempt is not self._attempt
            or observation.pair is not self._pair
        ):
            self.close()
            return False
        self._observation = observation
        self._phase = _Phase.PAIRED
        return True

    def review(self):
        if not self._at(_Phase.PAIRED):
            return None
        self._review = _Review(self._allocation, self._observation)
        self._phase = _Phase.REVIEW
        return self._review

    def decide(self, review, *, approve):
        if not self._at(_Phase.REVIEW) or review is not self._review:
            return None
        self._review = None
        if approve is not True:
            self.close()
            return None
        self._challenge = _nonce()
        self._phase = _Phase.APPROVED
        return self._challenge

    def redeem(self, origin, binding, proof):
        if (
            not self._at(_Phase.APPROVED)
            or origin != self._allocation.manager
            or not _matches(self._binding, binding)
            or not _matches(
                _proof(self._key, b"redeem", binding, self._challenge), proof
            )
        ):
            return None
        self._key = self._challenge = None
        self._phase = _Phase.REDEEMED
        # In-process fixture receipt only; no capability, cookie or route.
        return self._observation


class _ManagerDocument:
    def __init__(self, native_origin, frame_source):
        self._key = _nonce()
        self._native_origin = native_origin
        self._frame_source = frame_source
        self._signed_pin = False
        self.slot = None

    def submit_invite(self, host, origin, invite):
        self.slot = host.begin(origin, invite, self._key)
        return self.slot

    def on_frame_message(self, origin, source, slot, commitment):
        # WindowProxy identity can survive navigation; it is only a local
        # pairing check. The host pins the separate document's opening, below.
        if (
            self._signed_pin
            or origin != self._native_origin
            or source is not self._frame_source
            or not _matches(self.slot, slot)
            or not _value(commitment)
        ):
            return None
        self._signed_pin = True
        return _proof(self._key, b"pin", slot, commitment)

    def redeem_proof(self, binding, challenge):
        return _proof(self._key, b"redeem", binding, challenge)


class _PreNativeDocument:
    def __init__(self, source=None):
        self._opening = _nonce()
        self.source = source if source is not None else object()

    def hello(self, slot):
        return _frame_commitment(slot, self._opening)

    def exchange(self, host, origin, binding):
        # The opening crosses only this synthetic native-origin submission.
        # It is never put into the WindowProxy, ticket or parent message.
        return host.start_native(origin, binding, self._opening)


class ManagerTabBindingTests(unittest.TestCase):
    def setUp(self):
        label = secrets.token_hex(16)
        self.a = self.current = _Allocation(
            f"http://manager.{label}.localhost:12345",
            f"http://native.{label}.localhost:12346",
            object(),
            object(),
            object(),
            object(),
            1,
        )
        self.now = 0
        self.native = _SyntheticNative()
        self.host = _Handoff(
            self.a, lambda: self.current, lambda: self.now, self.native
        )
        self.frame = _PreNativeDocument()
        self.manager = _ManagerDocument(self.a.native, self.frame.source)

    def pin(self):
        slot = self.manager.submit_invite(self.host, self.a.manager, self.host.invite)
        self.assertIsNotNone(slot)
        commitment = self.frame.hello(slot)
        tag = self.manager.on_frame_message(
            self.a.native, self.frame.source, slot, commitment
        )
        binding = self.host.pin(self.a.manager, slot, commitment, tag)
        self.assertIsNotNone(binding)
        return binding

    def native_exchange(self, binding, *, confirmed=True):
        attempt = self.frame.exchange(self.host, self.a.native, binding)
        self.assertIsNotNone(attempt)
        # The adapter gets this attempt handle and private observation, not
        # the browser. The browser would get the native pairing HTTP response.
        observed = self.native._redeem(self.host._code, attempt, confirmed=confirmed)
        return self.host.finish_native(observed)

    def test_exact_tab_binding_native_observation_and_local_review(self):
        binding = self.pin()
        self.assertIsNone(self.host.review())  # Binding is not native auth.
        self.assertTrue(self.native_exchange(binding))
        self.assertEqual(self.native.calls, 1)
        self.assertIsNone(self.host.redeem(self.a.manager, binding, _nonce()))
        review = self.host.review()
        self.assertIs(review.allocation, self.a)
        self.assertIs(review.native, self.native.observation)
        self.assertIsNone(
            self.host.decide(_Review(self.a, review.native), approve=True)
        )
        challenge = self.host.decide(review, approve=True)
        proof = self.manager.redeem_proof(binding, challenge)
        self.assertIs(self.host.redeem(self.a.manager, binding, proof), review.native)
        self.assertIsNone(self.host.redeem(self.a.manager, binding, proof))
        self.assertIsNone(self.host.decide(review, approve=True))
        self.assertIsNone(self.frame.exchange(self.host, self.a.native, binding))
        self.assertEqual(self.native.calls, 1)

    def test_initial_submission_has_no_browser_freshness_or_tab_attestation(self):
        same_values = _Allocation(
            self.a.manager,
            self.a.native,
            self.a.manager_listener,
            self.a.native_listener,
            self.a.owner,
            self.a.workspace,
            self.a.generation,
        )
        with self.assertRaisesRegex(ValueError, "No current private allocation"):
            _Handoff(self.a, lambda: same_values, lambda: self.now, self.native)

        invite = self.host.invite
        other = _ManagerDocument(self.a.native, self.frame.source)
        self.assertIsNone(other.submit_invite(self.host, self.a.native, invite))
        self.assertIsNone(other.submit_invite(self.host, self.a.manager, _nonce()))
        self.assertIsNone(self.host.begin(self.a.manager, invite, b""))

        # Negative boundary: the same URL opened first in another tab can bind
        # that tab. Neither origin metadata nor local review can detect the copy.
        slot = other.submit_invite(self.host, self.a.manager, invite)
        self.assertIsNotNone(slot)
        self.assertIsNone(self.manager.submit_invite(self.host, self.a.manager, invite))
        commitment = self.frame.hello(slot)
        pin_proof = other.on_frame_message(
            self.a.native, self.frame.source, slot, commitment
        )
        binding = self.host.pin(self.a.manager, slot, commitment, pin_proof)
        self.assertTrue(self.native_exchange(binding))
        challenge = self.host.decide(self.host.review(), approve=True)
        self.assertIsNone(
            self.host.redeem(
                self.a.manager, binding, self.manager.redeem_proof(binding, challenge)
            )
        )
        self.assertIs(
            self.host.redeem(
                self.a.manager, binding, other.redeem_proof(binding, challenge)
            ),
            self.native.observation,
        )

    def test_matched_pre_native_message_and_separate_frame_opening(self):
        slot = self.manager.submit_invite(self.host, self.a.manager, self.host.invite)
        sibling = _PreNativeDocument()
        commitment = self.frame.hello(slot)
        for origin, source, challenge in (
            (self.a.manager, self.frame.source, slot),
            (self.a.native, sibling.source, slot),
            (self.a.native, self.frame.source, _nonce()),
        ):
            with self.subTest(origin=origin):
                self.assertIsNone(
                    self.manager.on_frame_message(origin, source, challenge, commitment)
                )
        tag = self.manager.on_frame_message(
            self.a.native, self.frame.source, slot, commitment
        )
        self.assertIsNone(
            self.manager.on_frame_message(
                self.a.native, self.frame.source, slot, sibling.hello(slot)
            )
        )
        self.assertIsNone(self.host.pin(self.a.manager, slot, sibling.hello(slot), tag))
        binding = self.host.pin(self.a.manager, slot, commitment, tag)
        self.assertIsNotNone(binding)
        self.assertIsNone(self.host.pin(self.a.manager, slot, commitment, tag))
        for frame in (sibling, _PreNativeDocument(self.frame.source)):
            # Same-origin tabs and replacements behind the same WindowProxy
            # can copy this binding but not open the original commitment.
            self.assertIsNone(frame.exchange(self.host, self.a.native, binding))
        self.assertIsNone(self.frame.exchange(self.host, self.a.manager, binding))
        self.assertIsNone(self.frame.exchange(self.host, self.a.native, _nonce()))
        self.assertEqual(self.native.calls, 0)
        self.assertTrue(self.native_exchange(binding))

    def test_copied_binding_wrong_origin_wrong_challenge_and_other_tab_proof(self):
        other = _ManagerDocument(self.a.native, object())
        binding = self.pin()
        self.assertTrue(self.native_exchange(binding))
        challenge = self.host.decide(self.host.review(), approve=True)
        good = self.manager.redeem_proof(binding, challenge)
        for origin, ticket, proof in (
            (self.a.native, binding, good),
            (self.a.manager.replace(":12345", ":12346"), binding, good),
            (self.a.manager, _nonce(), good),
            (self.a.manager, binding, _nonce()),
            (self.a.manager, binding, other.redeem_proof(binding, challenge)),
            (self.a.manager, binding, self.manager.redeem_proof(binding, _nonce())),
        ):
            with self.subTest(origin=origin):
                self.assertIsNone(self.host.redeem(origin, ticket, proof))
        self.assertIs(
            self.host.redeem(self.a.manager, binding, good), self.native.observation
        )

    def test_complete_proof_captured_before_consumption_is_not_a_copied_ticket(self):
        binding = self.pin()
        self.assertTrue(self.native_exchange(binding))
        challenge = self.host.decide(self.host.review(), approve=True)
        original = self.manager.redeem_proof(binding, challenge)
        captured = bytes(bytearray(original))
        # Negative boundary: the trusted transport and document realm must
        # protect an unused proof. Identical request bytes are indistinguishable.
        self.assertIs(
            self.host.redeem(self.a.manager, binding, captured), self.native.observation
        )
        self.assertIsNone(self.host.redeem(self.a.manager, binding, original))

    def test_different_native_redemption_cannot_satisfy_the_observation(self):
        binding = self.pin()
        attempt = self.frame.exchange(self.host, self.a.native, binding)
        self.assertIsNotNone(attempt)
        self.assertIsNone(self.frame.exchange(self.host, self.a.native, binding))
        unrelated = self.native._redeem(self.host._code, object(), confirmed=True)
        self.assertIsNotNone(unrelated)
        self.assertFalse(self.host.finish_native(unrelated))
        self.assertIsNone(self.host.review())

    def test_unconfirmed_native_exchange_is_not_replayed_or_reviewed(self):
        binding = self.pin()
        self.assertFalse(self.native_exchange(binding, confirmed=False))
        self.assertIsNone(self.host.review())
        self.assertIsNone(self.frame.exchange(self.host, self.a.native, binding))
        self.assertEqual(self.native.calls, 1)

    def test_local_denial_does_not_repeat_or_undo_native_pairing(self):
        binding = self.pin()
        self.assertTrue(self.native_exchange(binding))
        review = self.host.review()
        self.assertIsNone(self.host.decide(review, approve=False))
        self.assertIsNone(self.host.decide(review, approve=True))
        self.assertIsNone(self.host.redeem(self.a.manager, binding, _nonce()))
        self.assertIsNotNone(self.native.observation)
        self.assertEqual(self.native.calls, 1)

    def test_exact_deadline_fences_the_attempt(self):
        binding = self.pin()
        self.assertTrue(self.native_exchange(binding))
        challenge = self.host.decide(self.host.review(), approve=True)
        proof = self.manager.redeem_proof(binding, challenge)
        self.now = 30
        self.assertIsNone(self.host.redeem(self.a.manager, binding, proof))

    def test_original_allocation_loss_fences_the_attempt(self):
        binding = self.pin()
        self.current = None
        self.assertIsNone(self.frame.exchange(self.host, self.a.native, binding))
        self.current = self.a
        self.assertIsNone(self.frame.exchange(self.host, self.a.native, binding))
        self.assertEqual(self.native.calls, 0)

    def test_exact_native_attempt_loses_authority_if_original_scope_disappears(self):
        binding = self.pin()
        attempt = self.frame.exchange(self.host, self.a.native, binding)
        self.assertTrue(self.host.native_current(attempt))
        self.assertFalse(self.host.native_current(object()))
        self.current = None
        self.assertFalse(self.host.native_current(attempt))
        self.current = self.a
        self.assertFalse(self.host.native_current(attempt))

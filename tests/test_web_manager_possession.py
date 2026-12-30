"""Host state through real registered loopback workers; no native transport."""

import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from contextvars import Context
from dataclasses import replace
from hashlib import sha256
import socket
from threading import Event
from time import monotonic, sleep
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import web_manager_ingress as ingress
from oc_box import web_manager_possession as possession
from oc_box import web_manager_reservations as ports
from oc_box import workspace_control, workspace_service as service
from oc_box.web_guest_worker_drain import DrainReview
from oc_box.web_manager_stock_session import selected_session
from test_web_manager_ingress import wire
from test_web_studio_guest_owner import GuestOwnerFixture


_CODE = "Z" * 22
_OTHER = b"a" * 32
_FIRST = b"b" * 32
_OPENING = b"c" * 32


def form(*fields):
    return b"&".join(
        name + b"=" + base64.urlsafe_b64encode(value).rstrip(b"=")
        for name, value in fields
    )


def reply(attempt):
    port = attempt.listening.prelisten.native.address[1]
    return (
        f"HTTP/1.1 302 Found\r\nLocation: /\r\n"
        f"Set-Cookie: opencode_session_{port}={'s' * 10}.{'t' * 43}; "
        "Max-Age=2592000; Path=/; HttpOnly; SameSite=Lax\r\n"
        f"Access-Control-Allow-Origin: {attempt.origin}\r\n"
        "Content-Length: 0\r\nConnection: close\r\n\r\n"
    ).encode("ascii")


class PossessionTests(GuestOwnerFixture, unittest.TestCase):
    def test_send_only_model_prelude_reserves_only_the_exact_approved_choice(self):
        state = object.__new__(possession._Possession)
        state._read_only_chat = False
        state._chat_requires_read_grant = True
        state._session_ready = True
        state._session_project = "fixture"
        state._stock_entry = object()
        state._response = object()
        state._pairing = object()
        state._pairing_current = lambda: True
        state._chat_send_blocked = False
        state._chat_active = None
        state._composer_gate = possession.composer.Gate()
        state._send_gate = possession.stock_send.Gate()
        origin = "http://native." + "a" * 32 + ".localhost:13457"
        profile = state._selected_session = selected_session(
            origin, "ses_fixture", "/synthetic/project"
        )
        cookie = "fixture-cookie"
        mount, document = object(), object()
        proof = possession._ChatProof(object(), profile, state._session_project, cookie)
        state._chat = possession._ChatAdmission(document, mount, proof, _FIRST)
        approval = Mock(return_value=True)
        state._reads = SimpleNamespace(_approved_browser_document=approval)
        choice = possession.composer.choice(
            b'{"model":{"id":"fixture","providerID":"test"}}', "model"
        )
        request = ingress.Request(
            ingress.Operation.STOCK_CHOICE,
            ports.Role.NATIVE,
            origin,
            (),
            _exchange=SimpleNamespace(identity=object()),
            _native_cookie=cookie,
            stock_path=possession.composer.target(profile, "model", mutation=True),
            _stock_choice=choice,
        )
        approval.return_value = False
        self.assertIsNone(state._apply_composer(request))
        approval.assert_called_once_with(mount, document)
        approval.return_value = True
        for altered in (
            replace(request, _native_cookie="unrelated-cookie"),
            replace(request, stock_path=b"/api/session/ses_foreign/model"),
            replace(
                request,
                _stock_choice=possession.composer.choice(
                    b'{"model":{"id":"fixture","providerID":"test","variant":"high"}}',
                    "model",
                ),
            ),
            replace(
                request,
                stock_path=possession.composer.target(profile, "agent", mutation=True),
                _stock_choice=possession.composer.choice(b'{"agent":"plan"}', "agent"),
            ),
        ):
            with self.subTest(path=altered.stock_path):
                self.assertIsNone(state._apply_composer(altered))
                self.assertIsNone(state._composer_gate.choosing)
        active_chat = possession._ChatAttempt(state._chat, object(), "already sending")
        for owner, name, value in (
            (state, "_read_only_chat", True),
            (state, "_chat_active", active_chat),
            (state, "_chat_send_blocked", True),
            (state._send_gate, "active", object()),
            (state._send_gate, "unconfirmed", True),
        ):
            with self.subTest(field=name), patch.object(owner, name, value):
                self.assertIsNone(state._apply_composer(request))
                self.assertIsNone(state._composer_gate.choosing)

        attempt = state._apply_composer(request)
        self.assertIs(type(attempt), possession._StockComposerAttempt)
        self.assertIs(attempt.choice, choice)
        self.assertIs(attempt.profile, profile)
        self.assertIs(attempt.entry, state._stock_entry)
        self.assertIs(attempt, state._composer_gate.choosing)
        self.assertIsNone(state._apply_composer(request))

    def launch(self, stack, transport=None):
        proof = self.seal(stack)
        allocation = ports.DualReservations()
        stack.callback(allocation.close)
        pair = allocation.take()
        events, calls, reservations = [], [], []

        def reserve(listening, *, deadline):
            reservations.append(listening)
            return possession.ReservedNative(listening, _CODE, monotonic() + 30)

        def event(value, *, deadline):
            events.append(value)

        def redeem(attempt, *, deadline, current):
            calls.append(attempt)
            self.assertTrue(current())
            if transport is not None:
                return transport(attempt, current)
            return possession.NativeReply(attempt, reply(attempt))

        state = possession.bind_possession(
            proof,
            allocation,
            pair,
            reserve=reserve,
            manager=event,
            frame=event,
            redeem=redeem,
        )
        self.assertEqual(reservations, [state.coordinator._listening])
        stack.callback(state.coordinator.drain_review)
        stack.callback(state.close)
        invite = state.take_invitation()
        self.assertIsNotNone(invite)
        self.assertIsNone(state.take_invitation())
        self.assertTrue(state.coordinator.start())
        return state, pair, invite, events, calls

    def request(self, site, method, path, body=b""):
        raw = wire(site, method, path, origin=site.origin if body else None, body=body)
        with socket.create_connection(site.address, timeout=4) as peer:
            peer.sendall(raw)
            result = bytearray()
            try:
                while chunk := peer.recv(4096):
                    result.extend(chunk)
                    self.assertLessEqual(len(result), ingress._HEAD_LIMIT)
            except ConnectionResetError:
                pass
        return bytes(result)

    def post(self, site, path, *fields):
        return self.request(site, b"POST", path, form(*fields))

    def enroll(self, pair, events, invite, key):
        self.post(
            pair.manager, ingress.MANAGER_PATH, (b"invite", invite), (b"key", key)
        )
        event = events.pop(0)
        self.assertIs(event.operation, ingress.Operation.ENROLL)
        return event.value

    def pin(self, pair, events, slot, key):
        commitment = possession._frame_commitment(slot, _OPENING)
        self.post(
            pair.manager,
            ingress.MANAGER_PATH,
            (b"slot", slot),
            (b"commitment", commitment),
            (b"proof", possession._proof(key, b"pin", slot, commitment)),
        )
        event = events.pop(0)
        self.assertIs(event.operation, ingress.Operation.PIN)
        return event.value

    def submit_frame(self, pair, binding, opening):
        return self.post(
            pair.native,
            ingress.NATIVE_PATH,
            (b"binding", binding),
            (b"opening", opening),
        )

    def test_fixed_webcrypto_transcript_vector(self):
        slot = bytes(range(32))
        commitment = possession._frame_commitment(slot, b"\x22" * 32)
        self.assertEqual(
            commitment.hex(),
            "ecce746b1b7906d150df1930f30df8313937071b236ddee594e572e6a9574d95",
        )
        self.assertEqual(
            possession._proof(b"\x11" * 32, b"pin", slot, commitment).hex(),
            "bd86ba0796873aabde309da44c6e9be2c8565655c495d3c6548f7c31aea3f8fb",
        )

    def test_first_unused_invite_is_a_bearer_and_only_that_key_can_pin(self):
        with ExitStack() as stack:
            state, pair, invite, events, calls = self.launch(stack)
            # The copied tab wins first use; the intended tab has no prior
            # identity at the host. A copy after consumption cannot reopen it.
            slot = self.enroll(pair, events, invite, _FIRST)
            self.post(
                pair.manager,
                ingress.MANAGER_PATH,
                (b"invite", invite),
                (b"key", _OTHER),
            )
            commitment = possession._frame_commitment(slot, _OPENING)
            self.post(
                pair.manager,
                ingress.MANAGER_PATH,
                (b"slot", slot),
                (b"commitment", commitment),
                (b"proof", possession._proof(_OTHER, b"pin", slot, commitment)),
            )
            self.assertEqual(events, [])
            binding = self.pin(pair, events, slot, _FIRST)
            self.assertEqual(len(binding), 32)
            self.assertEqual(calls, [])
            self.assertIsNone(state.take_response())

    def test_copied_binding_replay_and_replaced_frame_then_exact_response(self):
        with ExitStack() as stack:
            state, pair, invite, events, calls = self.launch(stack)
            self.request(pair.manager, b"GET", ingress.MANAGER_PATH)
            doc = events.pop(0)
            self.assertIs(doc.operation, ingress.Operation.MANAGER_DOCUMENT)
            self.assertIsNone(doc.value)
            slot = self.enroll(pair, events, invite, _FIRST)
            self.request(pair.native, b"GET", ingress.NATIVE_PATH)
            self.assertEqual(events.pop(0).value, slot)
            binding = self.pin(pair, events, slot, _FIRST)
            commitment = possession._frame_commitment(slot, _OPENING)
            self.post(
                pair.manager,
                ingress.MANAGER_PATH,
                (b"slot", slot),
                (b"commitment", commitment),
                (b"proof", possession._proof(_FIRST, b"pin", slot, commitment)),
            )
            # A new frame document can get the same public slot and learn the
            # binding; it cannot open the previously pinned commitment.
            self.request(pair.native, b"GET", ingress.NATIVE_PATH)
            self.assertEqual(events.pop(0).value, slot)
            self.assertEqual(self.submit_frame(pair, binding, _OTHER), b"")
            self.assertEqual(self.submit_frame(pair, _OTHER, _OPENING), b"")
            self.assertEqual(calls, [])
            self.assertIsNone(state.take_response())
            raw = self.submit_frame(pair, binding, _OPENING)
            (attempt,) = calls
            self.assertEqual(attempt.code, _CODE)
            self.assertEqual(attempt.origin, pair.native.origin)
            self.assertEqual(raw, reply(attempt))
            self.assertNotIn(_CODE.encode(), raw)
            self.assertEqual(self.submit_frame(pair, binding, _OPENING), b"")
            self.assertEqual(len(calls), 1)
            self.assertIsNone(Context().run(state.take_response))
            witness = state.take_response()
            self.assertIs(type(witness), possession.ResponseWitness)
            self.assertEqual(witness.digest, sha256(raw).digest())
            self.assertIs(witness.exchange, attempt.exchange)
            self.assertIs(witness.listening, attempt.listening)
            self.assertIsNone(state.take_response())
            self.assertIs(
                state.coordinator.drain_review().verdict, DrainReview.VERIFIED
            )

    def test_wrong_attempt_leaks_and_partial_write_never_mint_a_witness(self):
        for scenario in ("copied attempt", "leaked code", "basic", "partial write"):
            with self.subTest(scenario=scenario), ExitStack() as stack:
                self.owner = service.Owner(
                    self.owner.box, self.path, self.data, guest_stop_token=self.token
                )

                def transport(attempt, current):
                    raw = reply(attempt)
                    if scenario == "copied attempt":
                        return possession.NativeReply(replace(attempt), raw)
                    if scenario == "leaked code":
                        raw = raw.replace(
                            b"Connection: close", b"X-Leak: " + _CODE.encode()
                        )
                    elif scenario == "basic":
                        raw = raw.replace(
                            b"Connection: close", b"Authorization: Basic synthetic"
                        )
                    return possession.NativeReply(attempt, raw)

                state, pair, invite, events, calls = self.launch(stack, transport)
                slot = self.enroll(pair, events, invite, _FIRST)
                binding = self.pin(pair, events, slot, _FIRST)
                send = socket.socket.sendall

                def split(stream, raw, *args):
                    if scenario == "partial write" and raw.startswith(b"HTTP/1.1 302"):
                        send(stream, raw[:8])
                        raise OSError("synthetic write interrupted")
                    return send(stream, raw, *args)

                with patch.object(socket.socket, "sendall", split):
                    got = self.submit_frame(pair, binding, _OPENING)
                self.assertEqual(
                    got, b"HTTP/1.1" if scenario == "partial write" else b""
                )
                self.assertIsNone(state.take_response())
                self.assertEqual(self.submit_frame(pair, binding, _OPENING), b"")
                self.assertEqual(len(calls), 1)

    def test_identical_concurrent_openings_can_spend_only_one_attempt(self):
        with ExitStack() as stack:
            state, pair, invite, events, calls = self.launch(stack)
            binding = self.pin(
                pair, events, self.enroll(pair, events, invite, _FIRST), _FIRST
            )
            with ThreadPoolExecutor(max_workers=2) as pool:
                work = [
                    pool.submit(self.submit_frame, pair, binding, _OPENING)
                    for _ in range(2)
                ]
                replies = [future.result(timeout=4) for future in work]
            (attempt,) = calls
            self.assertCountEqual(replies, (b"", reply(attempt)))
            self.assertIsNotNone(state.take_response())
            self.assertIsNone(state.take_response())

    def test_foreign_reserved_listener_cannot_be_substituted(self):
        with ExitStack() as stack:
            owner = self.seal(stack)
            allocation = ports.DualReservations()
            stack.callback(allocation.close)
            pair = allocation.take()

            def reserve(listening, *, deadline):
                return possession.ReservedNative(
                    replace(listening), _CODE, monotonic() + 30
                )

            with self.assertRaises(ingress.IngressError):
                possession.bind_possession(
                    owner,
                    allocation,
                    pair,
                    reserve=reserve,
                    manager=lambda *a, **k: None,
                    frame=lambda *a, **k: None,
                    redeem=lambda *a, **k: None,
                )
            self.assertTrue(allocation.close().confirmed)
            self.assertEqual(pair.native._socket.fileno(), -1)
            self.assertEqual(pair.manager._socket.fileno(), -1)

    def refusal(self, reserve, message):
        with ExitStack() as stack:
            owner = self.seal(stack)
            allocation = ports.DualReservations()
            stack.callback(allocation.close)
            pair = allocation.take()
            with self.assertRaisesRegex(ingress.IngressError, message):
                possession.bind_possession(
                    owner,
                    allocation,
                    pair,
                    reserve=reserve,
                    manager=lambda *a, **k: None,
                    frame=lambda *a, **k: None,
                    redeem=lambda *a, **k: None,
                )
            self.assertEqual(pair.manager._socket.fileno(), -1)

    def test_a_reservation_that_outlasts_the_window_says_it_was_slow(self):
        def slow(listening, *, deadline):
            sleep(max(0, deadline - monotonic()) + 0.05)
            return possession.ReservedNative(listening, _CODE, monotonic() + 30)

        with patch.object(possession, "_RESERVE_SECONDS", 0.5):
            self.refusal(slow, "answered too slowly")

    def test_a_prompt_refusal_is_not_blamed_on_slowness(self):
        def refused(listening, *, deadline):
            raise OSError("synthetic")

        self.refusal(refused, "was not admitted")

    def test_complete_local_write_does_not_authorize_consumption_after_stop(self):
        with ExitStack() as stack:
            state, pair, invite, events, calls = self.launch(stack)
            binding = self.pin(
                pair, events, self.enroll(pair, events, invite, _FIRST), _FIRST
            )
            raw = self.submit_frame(pair, binding, _OPENING)
            self.assertEqual(raw, reply(calls[0]))
            workspace_control.request_stop(self.path)
            self.assertIsNone(state.take_response())
            self.assertIsNone(state.take_response())
            self.assertIs(
                state.coordinator.drain_review().verdict, DrainReview.VERIFIED
            )

    def test_late_relay_result_after_revocation_stop_or_ttl_is_not_written(self):
        for scenario in ("revoke", "stop", "expiry"):
            with self.subTest(scenario=scenario), ExitStack() as stack:
                self.token = workspace_control.capture(self.path)
                self.owner = service.Owner(
                    self.owner.box, self.path, self.data, guest_stop_token=self.token
                )
                entered, proceed = Event(), Event()

                def transport(attempt, current):
                    entered.set()
                    proceed.wait(3)
                    return possession.NativeReply(attempt, reply(attempt))

                state, pair, invite, events, calls = self.launch(stack, transport)
                slot = self.enroll(pair, events, invite, _FIRST)
                binding = self.pin(pair, events, slot, _FIRST)
                raw = wire(
                    pair.native,
                    b"POST",
                    ingress.NATIVE_PATH,
                    origin=pair.native.origin,
                    body=form((b"binding", binding), (b"opening", _OPENING)),
                )
                try:
                    with socket.create_connection(
                        pair.native.address, timeout=4
                    ) as peer:
                        peer.sendall(raw)
                        self.assertTrue(entered.wait(2))
                        if scenario == "revoke":
                            state.close()
                        elif scenario == "stop":
                            workspace_control.request_stop(self.path)
                        else:
                            stack.enter_context(
                                patch.object(
                                    possession, "monotonic", lambda: state._expires
                                )
                            )
                        self.assertIsNone(state.take_response())
                        proceed.set()
                        self.assertEqual(peer.recv(4096), b"")
                finally:
                    proceed.set()
                self.assertEqual(len(calls), 1)
                self.assertIsNone(state.take_response())
                self.assertIs(
                    state.coordinator.drain_review().verdict, DrainReview.VERIFIED
                )

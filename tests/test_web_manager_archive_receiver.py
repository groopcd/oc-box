"""Private archive receiver framing and receipts with no actual sockets."""

import base64
from threading import Event, Lock
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import web_manager_archive_receiver as receiver
from oc_box import web_manager_operations as operations
from oc_box import web_manager_page as page
from oc_box import web_manager_workspace_actions as actions


_LABEL = "1" * 32
_MANAGER = f"http://manager.{_LABEL}.localhost:40101"
_NATIVE = f"http://native.{_LABEL}.localhost:40102"
_AUTHORITY = f"result.{_LABEL}.localhost:40103".encode("ascii")
_ORIGIN = "ws://" + _AUTHORITY.decode("ascii")
_KEY = bytes(range(32))
_CHALLENGE = bytes(range(32, 64))


def _head():
    return b"\r\n".join(
        (
            b"GET " + receiver._PATH + b" HTTP/1.1",
            b"Host: " + _AUTHORITY,
            b"Origin: " + _MANAGER.encode("ascii"),
            b"Connection: Upgrade",
            b"Upgrade: websocket",
            b"Sec-WebSocket-Version: 13",
            b"Sec-WebSocket-Key: " + base64.b64encode(bytes(range(16))),
            b"Sec-WebSocket-Protocol: " + receiver._PROTOCOL,
            b"Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits",
        )
    )


class ArchiveReceiverChecks(unittest.TestCase):
    def reserved_receiver(self):
        listener = Mock()
        stamp = (21, 1, 21)
        address = ("127.0.0.1", 40103)
        with (
            patch.object(receiver.socket, "socket", return_value=listener),
            patch.object(
                receiver.sockets,
                "_gateway_listener_snapshot",
                return_value=(stamp, address),
            ),
        ):
            channel = receiver.Receiver(_MANAGER)
        return channel, listener, stamp, address

    def test_unarmed_retirement_requires_exact_listener_closure(self):
        for closed, expected in (
            (True, receiver.Retirement.VERIFIED),
            (False, receiver.Retirement.UNCONFIRMED),
        ):
            with self.subTest(closed=closed):
                channel, listener, stamp, _ = self.reserved_receiver()
                with patch.object(
                    receiver.sockets, "_close_exact_gateway_socket", return_value=closed
                ) as retire:
                    self.assertIs(channel.finish(None), expected)
                    retire.return_value = True
                    self.assertIs(channel.close(), expected)
                    self.assertIs(channel.finish(None), expected)
                    retire.assert_called_once_with(listener, stamp)

    def test_join_does_not_replace_worker_completion_or_prove_an_on_time_exit(self):
        for completed, late in ((False, False), (True, True)):
            with self.subTest(completed=completed, late=late):
                channel, _, _, _ = self.reserved_receiver()
                worker = channel._thread = Mock()
                worker.is_alive.return_value = False
                channel._listener_closed = channel._peer_closed = True
                channel._worker_completed = completed
                with patch.object(
                    receiver,
                    "monotonic",
                    side_effect=(
                        1,
                        1 + receiver._JOIN_SECONDS + (0.01 if late else -0.01),
                    ),
                ):
                    self.assertIs(channel.close(), receiver.Retirement.UNCONFIRMED)
                channel._worker_completed = True
                self.assertIs(channel.close(), receiver.Retirement.UNCONFIRMED)

    def test_finish_timeout_stays_unconfirmed_after_cooperative_exit(self):
        channel, _, _, _ = self.reserved_receiver()
        worker = channel._thread = Mock()
        channel._sealed, channel._deadline = True, 50
        worker.is_alive.side_effect = (True, False)
        audience = actions._ArchiveResultAudience(
            operations.Scope("a", "b", "c"),
            b"f" * 24 + bytes(8),
            operations.Operation.WORKSPACE_BACKUP,
        )
        reply = actions._ArchiveResult(audience, 50, operations.State.COMPLETED)

        def finish_worker(_):
            if channel._stop.is_set():
                channel._listener_closed = channel._peer_closed = True
                channel._worker_completed = True
                channel._delivery = None

        worker.join.side_effect = finish_worker
        with patch.object(receiver, "monotonic", return_value=30):
            self.assertIs(channel.finish(reply), receiver.Retirement.UNCONFIRMED)
            self.assertTrue(channel._worker_completed)
            self.assertIs(channel.finish(reply), receiver.Retirement.UNCONFIRMED)
        self.assertIsNone(channel._delivery)
        self.assertEqual(worker.join.call_count, 2)

    def test_ambiguous_worker_start_preserves_the_original_handle(self):
        channel, listener, stamp, address = self.reserved_receiver()
        audience = actions._ArchiveResultAudience(
            operations.Scope("a", "b", "c"),
            b"f" * 24 + bytes(8),
            operations.Operation.WORKSPACE_BACKUP,
        )
        worker = Mock()
        worker.start.side_effect = RuntimeError()
        worker.is_alive.return_value = False
        with (
            patch.object(receiver, "monotonic", return_value=30),
            patch.object(receiver, "Thread", return_value=worker),
            patch.object(
                receiver.sockets,
                "_gateway_listener_snapshot",
                return_value=(stamp, address),
            ),
            patch.object(
                receiver.sockets, "_close_exact_gateway_socket", return_value=True
            ) as retire,
        ):
            channel.arm(audience, _KEY, deadline=50)
            self.assertIs(channel._thread, worker)
            self.assertTrue(channel._stop.is_set())
            channel._serve(_KEY)  # Simulate the original worker entering late.
            listener.accept.assert_not_called()
            self.assertIs(channel.close(), receiver.Retirement.UNCONFIRMED)
            retire.assert_called_once_with(listener, stamp)

    def test_worker_closes_the_exact_descriptors_even_if_the_proof_is_lost(self):
        for defect in (None, "listener", "peer", "unstamped"):
            with self.subTest(defect=defect):
                channel, listener, listener_stamp, address = self.reserved_receiver()
                worker = channel._thread = Mock()
                worker.is_alive.return_value = False
                channel._proof_deadline = 50
                peer, peer_stamp = Mock(), (31, 1, 31)
                peer.getsockname.return_value = address
                peer.get_inheritable.return_value = False
                listener.accept.return_value = peer, ("127.0.0.1", 40555)
                closes = []

                def retire(stream, stamp):
                    closes.append((stream, stamp))
                    return not (
                        defect == "listener"
                        and stream is listener
                        or defect == "peer"
                        and stream is peer
                    )

                with (
                    patch.object(receiver, "monotonic", return_value=30),
                    patch.object(
                        receiver.select, "select", return_value=([listener], [], [])
                    ),
                    patch.object(
                        receiver.sockets,
                        "_gateway_listener_snapshot",
                        return_value=(listener_stamp, address),
                    ),
                    patch.object(
                        receiver.sockets,
                        "_gateway_socket_identity",
                        return_value=peer_stamp,
                        side_effect=OSError() if defect == "unstamped" else None,
                    ),
                    patch.object(
                        receiver.sockets,
                        "_close_exact_gateway_socket",
                        side_effect=retire,
                    ),
                    patch.object(
                        channel, "_capture", side_effect=receiver.ReceiverError()
                    ),
                    patch.object(channel, "_await_delivery") as deliver,
                ):
                    channel._serve(_KEY)
                    self.assertTrue(channel._worker_completed)
                    deliver.assert_not_called()
                    self.assertIs(
                        channel.close(),
                        receiver.Retirement.VERIFIED
                        if defect is None
                        else receiver.Retirement.UNCONFIRMED,
                    )
                    if defect == "unstamped":
                        peer.detach.assert_called_once_with()
                        peer.close.assert_not_called()
                        self.assertEqual(closes, [(listener, listener_stamp)])
                    else:
                        self.assertEqual(
                            closes, [(listener, listener_stamp), (peer, peer_stamp)]
                        )

    def test_worker_proves_no_peer_only_without_an_ambiguous_accept(self):
        for defect in (None, BlockingIOError(), OSError()):
            with self.subTest(defect=type(defect)):
                channel, listener, stamp, address = self.reserved_receiver()
                worker = channel._thread = Mock()
                worker.is_alive.return_value = False
                channel._proof_deadline = 31
                listener.accept.side_effect = defect
                with (
                    patch.object(
                        receiver,
                        "monotonic",
                        side_effect=(30, 31, 32, 32)
                        if defect is not None
                        else (31, 32, 32),
                    ),
                    patch.object(
                        receiver.select, "select", return_value=([listener], [], [])
                    ),
                    patch.object(
                        receiver.sockets,
                        "_gateway_listener_snapshot",
                        return_value=(stamp, address),
                    ),
                    patch.object(
                        receiver.sockets,
                        "_close_exact_gateway_socket",
                        return_value=True,
                    ) as retire,
                ):
                    channel._serve(_KEY)
                    self.assertIs(
                        channel.close(),
                        receiver.Retirement.UNCONFIRMED
                        if type(defect) is OSError
                        else receiver.Retirement.VERIFIED,
                    )
                    retire.assert_called_once_with(listener, stamp)

    def test_exact_upgrade_refuses_credentials_and_ambiguous_envelopes(self):
        head = _head()
        reply = receiver._upgrade(head, _AUTHORITY, _MANAGER.encode())
        self.assertIn(b"101 Switching Protocols", reply)
        self.assertNotIn(b"Sec-WebSocket-Extensions:", reply)
        for invalid in (
            head.replace(b"GET ", b"POST "),
            head.replace(receiver._PATH, receiver._PATH + b"?ticket=x"),
            head.replace(_MANAGER.encode(), _NATIVE.encode()),
            head.replace(_AUTHORITY, b"127.0.0.1:40103"),
            head + b"\r\nOrigin: " + _MANAGER.encode(),
            head + b"\r\nCookie: ignored=anything",
            head + b"\r\nAuthorization: Basic anything",
            head + b"\r\nContent-Length: 0",
            head + b"\r\nX-Forwarded-Host: somewhere",
        ):
            with self.assertRaises(receiver.ReceiverError):
                receiver._upgrade(invalid, _AUTHORITY, _MANAGER.encode())

    def test_fixed_page_exposes_only_its_own_result_origin_to_manager_csp(self):
        pair = SimpleNamespace(
            manager=SimpleNamespace(origin=_MANAGER),
            native=SimpleNamespace(origin=_NATIVE),
        )
        document = page.load(pair, settings=True, archive_result=_ORIGIN)
        policy, _, body = document.html.partition(b"\r\n\r\n")
        self.assertIn(b"connect-src 'self' " + _ORIGIN.encode() + b";", policy)
        self.assertIn(b'data-archive-result="' + _ORIGIN.encode() + b'"', body)
        self.assertNotIn(_ORIGIN.encode(), document.frame(bytes(32)))
        for rejected in (
            _ORIGIN + "/",
            _ORIGIN.replace(_LABEL, "2" * 32),
            _ORIGIN.replace("40103", "40102"),
        ):
            with self.assertRaises(ValueError):
                page.load(pair, settings=True, archive_result=rejected)

    def test_proof_and_single_delivery_on_the_same_pinned_peer(self):
        channel = object.__new__(receiver.Receiver)
        channel._gate, channel._stop = Lock(), Event()
        channel._manager_origin, channel._authority = _MANAGER.encode(), _AUTHORITY
        channel._proved_peer = None
        channel._sealed = False
        channel._proof_deadline, channel._deadline = 50, 80
        audience = channel._audience = actions._ArchiveResultAudience(
            operations.Scope("a", "b", "c"),
            b"f" * 24 + bytes(8),
            operations.Operation.WORKSPACE_BACKUP,
        )
        proof = receiver._mac(_KEY, b"prove", _CHALLENGE)
        mask = b"mask"
        stream = bytearray(_head() + b"\r\n\r\n")
        peer, stamp = Mock(), object()

        def receive(_, size):
            part = bytes(stream[:size])
            del stream[:size]
            return part

        def challenge(data):
            self.assertTrue(data.endswith(b"\x82\x20" + _CHALLENGE))
            stream.extend(b"\x82\xa0" + mask)
            stream.extend(value ^ mask[i % 4] for i, value in enumerate(proof))

        peer.sendall.side_effect = challenge
        with (
            patch.object(receiver, "monotonic", return_value=30),
            patch.object(actions, "monotonic", return_value=30),
            patch.object(receiver.secrets, "token_bytes", return_value=_CHALLENGE),
            patch.object(
                receiver.sockets, "_gateway_socket_identity", return_value=stamp
            ),
            patch.object(
                receiver.select, "select", return_value=([], [], [])
            ) as readiness,
            patch.object(channel, "_receive", side_effect=receive),
        ):
            self.assertTrue(channel.waiting(audience))
            self.assertFalse(channel.proof_current(audience, until=80))
            self.assertEqual(channel._capture(peer, _KEY, stamp), _CHALLENGE)
            self.assertFalse(channel.waiting(audience))
            self.assertTrue(channel.proof_current(audience, until=80))
            for other, until in ((object(), 80), (audience, 79)):
                with channel.seal(other, until=until, deadline=90) as sealed:
                    self.assertIs(sealed, False)
            with patch.object(receiver, "monotonic", return_value=80):
                with channel.seal(audience, until=80, deadline=90) as sealed:
                    self.assertIs(sealed, False)
            readiness.return_value = ([peer], [], [])
            with channel.seal(audience, until=80, deadline=90) as sealed:
                self.assertIs(sealed, False)
            self.assertFalse(channel._sealed)
            readiness.return_value = ([], [], [])
            with channel.seal(audience, until=80, deadline=90) as sealed:
                self.assertIs(sealed, True)
                self.assertTrue(channel._sealed)
            channel.stop_unsealed()
            self.assertFalse(channel._stop.is_set())
            reply = channel._delivery = actions._ArchiveResult(
                audience, 90, operations.State.COMPLETED
            )
            peer.sendall.reset_mock(side_effect=True)
            readiness.return_value = (
                [peer],
                [],
                [],
            )  # A peer that sent anything is refused.
            channel._await_delivery(peer, _KEY, _CHALLENGE, stamp)
            peer.sendall.assert_not_called()
            readiness.return_value = ([], [], [])
            channel._await_delivery(peer, _KEY, _CHALLENGE, object())
            peer.sendall.assert_not_called()
            channel._await_delivery(peer, _KEY, _CHALLENGE, stamp)
            peer.sendall.assert_called_once_with(
                b"\x82\x21s"
                + receiver._mac(_KEY, b"result", _CHALLENGE + b"s")
                + b"\x88\x02\x03\xe8"
            )
            self.assertIsNone(reply.take(audience))
            channel.abandon(object())
            self.assertFalse(channel._stop.is_set())
            channel.abandon(audience)
            self.assertTrue(channel._stop.is_set())

"""Accepted-worker terminal pump tests: only synthetic authorities and socketpairs."""

import base64
import json
import os
import socket
import struct
from threading import Event, current_thread
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import tui_backend, tui_terminal, web_guest_worker_drain as worker
from oc_box import web_manager_access as manager, web_manager_terminal as terminal
from oc_box import web_manager_acceptors as acceptors
from oc_box import web_manager_reservations as ports
from oc_box import web_manager_terminal_browser as browser
from oc_box import web_manager_terminal_frames as frames
from oc_box import web_manager_terminal_stream as stream
from oc_box import web_studio_attach as attach
from oc_box.web_manager_access import GuestGrant
from oc_box.web_studio_guest_owner import GuestOwnerIdentity
from fixture_context import ContextTestCase
from test_web_manager_terminal_commands import detach, resize, typed_input
from test_web_manager_terminal_frames import FixtureEmulator


class PumpTests(ContextTestCase):
    def setUp(self):
        self.enter_context(patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}))
        self.enter_context(
            patch.object(tui_terminal, "TerminalEmulator", FixtureEmulator)
        )
        self.configure_scope("http://127.0.0.1:8123", "http://127.0.0.2:8124")
        self.release = Mock()
        self.handle = tui_backend.TerminalHandle(
            ["synthetic-client"],
            {},
            self.release,
            self.target.session_id,
            existing_only=True,
        )
        self.attach = Mock(return_value=self.handle)
        self.released = Mock(
            return_value=self.handle
        )  # Independent synthetic owner witness.
        self.pty = Mock(spec=terminal._BoundedPTY())
        self.pty.state = "connected"
        self.pty.cleanup_confirmed = True
        self.pty.native_exit_verified = False
        self.pty.send.return_value = True
        self.pty.read.return_value = b""
        self.enter_context(patch.object(terminal, "_BoundedPTY", return_value=self.pty))
        self.workers = worker.AcceptedWorkers(activities_per_worker=1)
        self.addCleanup(self.workers.close, timeout=2)
        self.done = Event()
        self.lease_lost = Event()
        self.results = []
        self.errors = []

    def configure_scope(self, native_origin, manager_origin):
        self.scope = manager.ManagerScope(
            "1" * 32,
            "2" * 32,
            "3" * 64,
            native_origin,
            manager_origin,
        )
        self.browser = GuestGrant(expires_at=monotonic() + 15)
        self.access = manager.ManagerAccess(
            self.scope,
            observe_owner=lambda: self.scope,
            observe_browser=lambda browser: browser,
        )
        self.grant = self.access.approve(
            self.browser, frozenset({manager.Capability.TERMINAL_CONTROL})
        )
        self.target = frames.TerminalTarget(self.scope, "ses_fixture")
        self.approval = frames.TerminalApproval(self.grant, self.target)

    def test_terminal_101_refuses_bytes_arriving_after_writable_validation(self):
        owned, peer = socket.socketpair()
        with owned, peer:
            peer.setblocking(False)
            pump = object.__new__(stream._Pump)
            pump.stream = owned
            pump.use = object()
            pump.end = monotonic() + 2
            pump.admission = SimpleNamespace(
                upgrade=SimpleNamespace(
                    reply=b"HTTP/1.1 101 Switching Protocols\r\n\r\n"
                ),
                workers=SimpleNamespace(current=lambda _: True),
            )

            def ready(event, deadline, authorize):
                self.assertTrue(pump._flags(event, 0) & event)
                self.assertLess(monotonic(), deadline)
                self.assertTrue(authorize())
                peer.sendall(b"before upgrade")
                return True

            pump._ready = ready
            pump.authorized = lambda *_: True
            with self.assertRaises(stream.TerminalStreamError):
                pump.upgrade()
            with self.assertRaises(BlockingIOError):
                peer.recv(1)

    def test_slow_owner_check_is_tolerated_up_to_a_limit(self):
        pump = object.__new__(stream._Pump)
        pump.use = object()
        pump.cancelled = Event()
        pump.admission = SimpleNamespace(
            workers=SimpleNamespace(current=lambda _: True)
        )
        clock = [100.0]
        with patch.object(stream, "monotonic", lambda: clock[0]):
            for seconds, accepted in ((0.1, True), (4.5, True), (5.5, False)):
                with self.subTest(seconds=seconds):

                    def observe(original, *, lease, deadline, seconds=seconds):
                        clock[0] += seconds
                        return original

                    pump.observe = observe
                    self.assertIs(pump.scope(clock[0] + 10, None), accepted)

    def run_worker(self, *, small_buffer=False, upgrade=None, single_lifetime=False):
        owned, peer = socket.socketpair()
        self.addCleanup(peer.close)
        peer.settimeout(2)
        if small_buffer:
            owned.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)

        def run(use):
            admitted = stream.TerminalStreamAdmission(
                self.workers,
                use,
                object(),
                self.access,
                self.approval,
                self.browser,
                self.scope.manager_origin,
                upgrade=upgrade,
                single_lifetime=single_lifetime,
            )
            owner_thread = current_thread()

            def observe(original, *, lease, deadline):
                if (
                    current_thread() is not owner_thread
                    or original is not admitted
                    or (
                        lease is not None
                        and (lease is not self.handle or self.lease_lost.is_set())
                    )
                    or monotonic() >= deadline
                ):
                    return None
                return admitted

            try:
                self.results.append(
                    stream.pump_terminal_stream(
                        admitted,
                        observe=observe,
                        attach=self.attach,
                        observe_released=None if single_lifetime else self.released,
                    )
                )
                self.worker_live_after_run = self.workers.current(use)
            except Exception as error:
                self.errors.append(error)
            finally:
                self.done.set()

        if not self.workers.dispatch(owned, run):
            owned.close()
            self.fail("Synthetic worker was not counted.")
        return peer

    def result(self):
        self.assertTrue(self.done.wait(2), "Original worker did not leave its pump.")
        self.assertEqual(self.errors, [])
        self.assertEqual(len(self.results), 1)
        return self.results[0]

    def read_exact(self, sock, size):
        data = bytearray()
        while len(data) < size:
            part = sock.recv(size - len(data))
            self.assertTrue(part, "Truncated output record.")
            data.extend(part)
        return bytes(data)

    def header(self, sock):
        magic, kind, size = stream._HEADER.unpack(
            self.read_exact(sock, stream._HEADER.size)
        )
        self.assertEqual(magic, b"OMS\x01")
        self.assertLessEqual(
            size, stream.MAX_VIEWPORT_JSON_BYTES + stream._COUNTERS.size
        )
        return stream.Record(kind), size

    def read_record(self, sock):
        kind, size = self.header(sock)
        return kind, self.read_exact(sock, size)

    def started(self, sock):
        self.assertEqual(self.read_record(sock), (stream.Record.LOCAL_CLIENT, b""))
        kind, body = self.read_record(sock)
        self.assertEqual(kind, stream.Record.VIEWPORT)
        self.assertEqual(stream._COUNTERS.unpack_from(body), (1, 0))
        self.assertEqual(json.loads(body[stream._COUNTERS.size :])["columns"], 80)

    def test_fragmented_binary_input_resize_and_detach_share_one_counted_lease(self):
        peer = self.run_worker()
        self.started(peer)
        data = b"\x00\x03\xff\x1b[19~"
        request = typed_input(data)
        peer.sendall(request[:-1])
        peer.settimeout(0.06)
        with self.assertRaises(TimeoutError):
            peer.recv(1)
        self.pty.send.assert_not_called()
        peer.settimeout(2)
        peer.sendall(request[-1:])
        kind, body = self.read_record(peer)
        self.assertEqual(
            (kind, stream._COUNTERS.unpack(body)), (stream.Record.INPUT_ACK, (1, 0))
        )
        self.pty.send.assert_called_once_with(data)

        peer.sendall(resize(10, 4, serial=2))
        kind, body = self.read_record(peer)
        self.assertEqual(
            (kind, stream._SIZE_ACK.unpack(body)),
            (stream.Record.RESIZE_ACK, (2, 1, 10, 4)),
        )
        kind, body = self.read_record(peer)
        self.assertEqual(kind, stream.Record.VIEWPORT)
        self.assertEqual(stream._COUNTERS.unpack_from(body), (2, 1))
        self.assertEqual(json.loads(body[stream._COUNTERS.size :])["columns"], 10)

        peer.sendall(detach(3))
        kind, body = self.read_record(peer)
        self.assertEqual(kind, stream.Record.RETIRED)
        self.assertEqual(stream._RETIRE.unpack_from(body), (3, 1))
        self.assertEqual(body[stream._RETIRE.size :], b"detached")
        result = self.result()
        self.assertEqual(
            result.status, terminal.TerminalStatus("retired", "detached", True)
        )
        self.assertTrue(result.retirement_sent)
        self.assertTrue(result.activity_confirmed)
        self.assertFalse(self.worker_live_after_run)
        self.assertEqual(peer.recv(1), b"")
        self.assertIs(self.workers.close_review(timeout=2), worker.DrainReview.VERIFIED)
        self.attach.assert_called_once_with(
            self.scope.workspace_id, "ses_fixture", existing_only=True
        )
        self.release.assert_called_once()
        self.assertIs(self.released.call_args.kwargs["lease"], self.handle)

    def test_input_keeps_a_stream_open_and_thirty_idle_minutes_close_it(self):
        # Only the idle timer's clock is moved; deadlines stay on real time.
        skew = [0.0]
        self.enter_context(
            patch.object(terminal, "monotonic", lambda: monotonic() + skew[0])
        )
        peer = self.run_worker()
        self.started(peer)
        for serial, elapsed in enumerate((1500, 3000, 4500), 1):
            skew[0] = elapsed
            peer.sendall(typed_input(b"x", serial=serial))
            self.assertEqual(self.read_record(peer)[0], stream.Record.INPUT_ACK)
        self.assertFalse(self.done.is_set())
        skew[0] = 4500 + terminal.IDLE_SECONDS
        kind, body = self.read_record(peer)
        self.assertEqual(kind, stream.Record.RETIRED)
        self.assertEqual(body, stream._RETIRE.pack(0, True) + b"idle")
        self.assertEqual(self.result().status.reason, "idle")
        self.release.assert_called_once()

    def test_backpressured_viewport_never_appends_retirement_to_partial_record(self):
        self.enter_context(patch.object(frames, "_PUBLISH_SECONDS", 0.25))
        peer = self.run_worker(small_buffer=True)
        self.started(peer)
        peer.sendall(resize(400, 160))
        self.assertEqual(self.read_record(peer)[0], stream.Record.RESIZE_ACK)
        kind, size = self.header(peer)
        self.assertEqual(kind, stream.Record.VIEWPORT)
        self.assertGreater(size, 100_000)
        # The worker times out writing this body. Do not drain it while active.
        result = self.result()
        self.assertFalse(result.retirement_sent)
        self.assertTrue(result.activity_confirmed)
        sent = 0
        while part := peer.recv(8192):
            sent += len(part)
        self.assertLess(sent, size)
        self.pty.send.assert_not_called()
        self.release.assert_called_once()

    def test_lease_revocation_during_partial_command_does_not_dispatch_or_restart(self):
        peer = self.run_worker()
        self.started(peer)
        peer.sendall(typed_input(b"xy")[:-1])
        self.lease_lost.set()
        result = self.result()
        self.assertEqual(result.status.reason, "authorization-lost")
        self.assertFalse(result.retirement_sent)
        self.assertTrue(result.activity_confirmed)
        try:
            self.assertEqual(peer.recv(1), b"")
        except ConnectionResetError:
            pass  # The unread command prefix may reset the closed exchange.
        self.pty.send.assert_not_called()
        self.attach.assert_called_once()
        self.release.assert_called_once()

    def test_local_cleanup_cannot_discharge_missing_owner_release_proof(self):
        self.released.return_value = None
        peer = self.run_worker()
        self.started(peer)
        peer.sendall(detach())
        kind, body = self.read_record(peer)
        self.assertEqual(kind, stream.Record.RETIRED)
        self.assertEqual(
            stream._RETIRE.unpack_from(body), (1, 1)
        )  # Local cleanup only.
        result = self.result()
        self.assertTrue(result.retirement_sent)
        self.assertTrue(result.status.local_cleanup_confirmed)
        self.assertFalse(result.activity_confirmed)
        self.assertIs(
            self.workers.close_review(timeout=2), worker.DrainReview.UNCONFIRMED
        )

    def test_single_lifetime_refuses_detach_opcode(self):
        self._exercise_forbidden_detach(detach())

    def test_single_lifetime_refuses_the_whole_input_containing_ctrl_bracket(self):
        self._exercise_forbidden_detach(typed_input(b"prefix\x1dsuffix"))

    def _exercise_forbidden_detach(self, command):
        peer = self.run_worker(single_lifetime=True)
        self.started(peer)
        peer.sendall(command)
        result = self.result()
        self.assertEqual(
            result.status,
            terminal.TerminalStatus("retired", "authorization-lost", True),
        )
        self.assertFalse(result.retirement_sent)
        self.assertFalse(result.activity_confirmed)
        self.assertFalse(self.worker_live_after_run)
        self.assertEqual(peer.recv(1), b"")
        self.pty.send.assert_not_called()
        self.attach.assert_called_once()
        self.release.assert_called_once()
        self.released.assert_not_called()
        self.assertIs(
            self.workers.close_review(timeout=2), worker.DrainReview.UNCONFIRMED
        )

    def _attached_scope(self):
        """Point the fixture at a live attached pair, the only upgraded caller."""
        identity = GuestOwnerIdentity(
            "1" * 32,
            "2" * 32,
            "3" * 64,
            "synthetic",
            "http://127.0.0.1:8126",
            123,
            "2.4.1",
        )
        allocation = ports.DualReservations()
        self.addCleanup(allocation.close)
        pair = allocation.take()
        listening = allocation.activate(
            pair,
            expected_scope=identity,
            recheck=lambda *_args, **_kw: identity,
        )
        owner = attach.AttachedStudioOwner.__new__(attach.AttachedStudioOwner)
        owner._identity, owner._retired = identity, False
        owner._control_socket = owner._live_owner = None
        coordinator = acceptors.PairedAcceptors(
            allocation,
            listening,
            observe=lambda *_args, **_kw: identity,
            native=None,
            manager=None,
        )
        self.addCleanup(coordinator.drain_review)
        self.assertTrue(coordinator.start())
        self.scope = scope = manager.AttachedTerminalScope(
            owner, coordinator, deadline=monotonic() + 2
        )
        self.access = manager.ManagerAccess(
            scope,
            observe_owner=lambda: scope,
            observe_browser=lambda browser: browser,
        )
        self.grant = self.access.approve(
            self.browser, frozenset({manager.Capability.TERMINAL_CONTROL})
        )
        self.target = frames.TerminalTarget(scope, "ses_fixture")
        self.approval = frames.TerminalApproval(self.grant, self.target)
        return scope.manager_origin.encode("ascii")

    def _upgrade_head(
        self, origin=b"http://manager." + b"a" * 32 + b".localhost:40001"
    ):
        host = origin.removeprefix(b"http://")
        proof = b".".join(
            base64.urlsafe_b64encode(value * 32).rstrip(b"=") for value in (b"n", b"p")
        )
        head = b"\r\n".join(
            (
                b"GET " + browser.PATH + b" HTTP/1.1",
                b"Host: " + host,
                b"Origin: " + origin,
                b"Connection: Upgrade",
                b"Upgrade: websocket",
                b"Sec-WebSocket-Version: 13",
                b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
                b"Sec-WebSocket-Protocol: "
                + browser.PROTOCOL
                + b", oc-box.proof."
                + proof,
                b"Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits",
            )
        )
        return head, host, origin, proof

    def test_fixed_websocket_upgrade_refuses_altered_heads(self):
        head, host, origin, proof = self._upgrade_head()
        for invalid in (
            head.replace(b"Origin:", b"Other:"),
            head.replace(b"Origin: " + origin, b"Origin: http://unrelated.localhost"),
            head.replace(b"Connection: Upgrade", b"Connection: Upgrade, close"),
            head.replace(b"Connection: Upgrade", b"Connection: Upgrade, Upgrade"),
            head + b"\r\nCookie: secret",
            head + b"\r\nContent-Length: 0",
            head + b"\r\nHost: " + host,
        ):
            with self.assertRaises(browser.TerminalBrowserError):
                browser.parse_upgrade(invalid, authority=host, origin=origin)
        upgrade = browser.parse_upgrade(head, authority=host, origin=origin)
        self.assertEqual((upgrade.challenge, upgrade.proof), (b"n" * 32, b"p" * 32))
        self.assertIn(
            b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", upgrade.reply
        )
        self.assertNotIn(proof, upgrade.reply)
        self.assertNotIn(b"Extensions", upgrade.reply)

    def test_upgraded_stream_carries_fragmented_masked_input_and_detach(self):
        head, host, origin, _ = self._upgrade_head(self._attached_scope())
        upgrade = browser.parse_upgrade(head, authority=host, origin=origin)

        def masked(record, *, flags=0x82):
            mask = b"ABCD"
            self.assertLess(len(record), 126)
            return (
                bytes((flags, 128 | len(record)))
                + mask
                + bytes(value ^ mask[i % 4] for i, value in enumerate(record))
            )

        def framed(peer):
            flag, size = self.read_exact(peer, 2)
            self.assertEqual(flag, 0x82)
            if size in (126, 127):
                size = int.from_bytes(
                    self.read_exact(peer, 2 if size == 126 else 8), "big"
                )
            record = self.read_exact(peer, size)
            magic, kind, body_size = stream._HEADER.unpack_from(record)
            self.assertEqual(
                (magic, body_size), (b"OMS\x01", len(record) - stream._HEADER.size)
            )
            return stream.Record(kind), record[stream._HEADER.size :]

        peer = self.run_worker(upgrade=upgrade)
        self.assertEqual(self.read_exact(peer, len(upgrade.reply)), upgrade.reply)
        self.assertEqual(framed(peer), (stream.Record.LOCAL_CLIENT, b""))
        self.assertEqual(framed(peer)[0], stream.Record.VIEWPORT)
        request = typed_input(b"xy")
        peer.sendall(masked(request[:8], flags=0x02) + masked(request[8:], flags=0x80))
        self.assertEqual(
            framed(peer), (stream.Record.INPUT_ACK, struct.pack("!QQ", 1, 0))
        )
        self.pty.send.assert_called_once_with(b"xy")
        peer.sendall(masked(detach(2)))
        self.assertEqual(
            framed(peer),
            (stream.Record.RETIRED, stream._RETIRE.pack(2, 1) + b"detached"),
        )
        self.assertTrue(self.result().activity_confirmed)


if __name__ == "__main__":
    unittest.main()

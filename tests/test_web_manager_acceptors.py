"""Paired coordinator probes over ephemeral loopback sockets only."""

from contextlib import suppress
from dataclasses import replace
import os
import socket
from threading import Event, Thread, current_thread
import unittest
from unittest.mock import Mock, patch

from oc_box import web_manager_acceptors as acceptors
from oc_box import web_manager_reservations as ports
from oc_box import workspace_service as service
from oc_box.web_guest_worker_drain import DrainReview


class PairedAcceptorTests(unittest.TestCase):
    def pair(self):
        allocation = ports.DualReservations()
        self.addCleanup(allocation.close)
        scope = object()
        listening = allocation.activate(
            allocation.take(), expected_scope=scope, recheck=lambda *a, **k: scope
        )
        return allocation, listening, scope

    def coordinator(self, allocation, listening, **options):
        coordinator = acceptors.PairedAcceptors(allocation, listening, **options)
        self.addCleanup(coordinator.drain_review)
        return coordinator

    def client(self, site):
        peer = socket.create_connection(site.address, timeout=3)
        self.addCleanup(peer.close)
        return peer

    def test_exact_role_and_registry_before_io_no_fallback_and_idle_drain(self):
        allocation, listening, scope = self.pair()
        pair = listening.prelisten
        seen = []

        def observe(original, *, deadline):
            self.assertIs(original, listening)
            return scope

        def handler(site, use):
            if not coordinator._workers.current(use):
                return
            use.stream.settimeout(1)
            seen.append(site)
            use.stream.sendall(site.role.value.encode() + b":" + use.stream.recv(1))
            return False

        coordinator = self.coordinator(
            allocation, listening, observe=observe, native=handler, manager=handler
        )
        foreign = self.coordinator(
            allocation, replace(listening), observe=observe, native=None, manager=None
        )
        self.assertFalse(foreign.start())
        self.assertIsNone(foreign.drain_review().sockets)
        self.assertTrue(coordinator.start())
        duplicate = self.coordinator(
            allocation, listening, observe=observe, native=None, manager=None
        )
        self.assertFalse(duplicate.start())
        self.assertIsNone(duplicate.drain_review().sockets)
        for site in (pair.manager, pair.native):
            with self.client(site) as peer:
                peer.sendall(b"x")
                reply = peer.makefile("rb")
                with reply:
                    self.assertEqual(reply.read(), site.role.value.encode() + b":x")
        self.assertEqual(seen, [pair.manager, pair.native])
        receipt = coordinator.drain_review()
        self.assertIs(receipt.verdict, DrainReview.VERIFIED)
        self.assertTrue(receipt.sockets.confirmed)
        for site in (pair.native, pair.manager):
            self.assertEqual(site._socket.fileno(), -1)

    def test_capacity_is_shared_unclaimed_does_not_dispatch_and_waiting_worker_retained(
        self,
    ):
        allocation, listening, scope = self.pair()
        entered, release = Event(), Event()
        used = []

        def hold(site, use):
            used.append((site, use))
            entered.set()
            release.wait(4)

        coordinator = self.coordinator(
            allocation,
            listening,
            observe=lambda *a, **k: scope,
            native=hold,
            manager=hold,
            capacity=1,
        )
        try:
            self.assertTrue(coordinator.start())
            self.client(listening.prelisten.native)
            self.assertTrue(entered.wait(3))
            manager = self.client(listening.prelisten.manager)
            self.assertEqual(manager.recv(1), b"")
            self.assertEqual([site for site, _ in used], [listening.prelisten.native])
            receipt = coordinator.drain_review(timeout=0.25)
            self.assertIs(receipt.verdict, DrainReview.WAITING)
            self.assertIs(receipt.native_acceptor, DrainReview.VERIFIED)
            self.assertIs(receipt.manager_acceptor, DrainReview.VERIFIED)
            self.assertTrue(receipt.sockets.confirmed)
            self.assertIs(receipt.workers, DrainReview.WAITING)
            self.assertTrue(coordinator._workers.retains(used[0][1].stream))
            self.assertTrue(used[0][1].cancelled)
        finally:
            release.set()
        self.assertIs(coordinator.drain_review().verdict, DrainReview.VERIFIED)

        allocation, listening, scope = self.pair()
        native = Mock()
        coordinator = self.coordinator(
            allocation,
            listening,
            observe=lambda *a, **k: scope,
            native=native,
            manager=None,
        )
        self.assertTrue(coordinator.start())
        self.assertEqual(self.client(listening.prelisten.manager).recv(1), b"")
        native.assert_not_called()
        self.assertIs(coordinator.drain_review().verdict, DrainReview.VERIFIED)

    def test_pending_acceptor_socket_retained_until_original_observer_returns(self):
        allocation, listening, scope = self.pair()
        entered, release = Event(), Event()
        handler = Mock()

        def observe(original, *, deadline):
            if (
                current_thread() is coordinator._native.thread
                and coordinator._native.pending
            ):
                entered.set()
                release.wait(3)
            return scope

        coordinator = self.coordinator(
            allocation, listening, observe=observe, native=handler, manager=handler
        )
        try:
            self.assertTrue(coordinator.start())
            peer = self.client(listening.prelisten.native)
            self.assertTrue(entered.wait(2))
            original = coordinator._native.pending.stream
            receipt = coordinator.drain_review(timeout=0.25)
            self.assertIs(receipt.native_acceptor, DrainReview.WAITING)
            self.assertTrue(receipt.sockets.confirmed)
            self.assertIs(receipt.workers, DrainReview.VERIFIED)
            self.assertIs(coordinator._native.pending.stream, original)
            self.assertGreaterEqual(original.fileno(), 0)
        finally:
            release.set()
        self.assertEqual(peer.recv(1), b"")
        self.assertIs(coordinator.drain_review().verdict, DrainReview.VERIFIED)
        self.assertEqual(original.fileno(), -1)
        handler.assert_not_called()

    def test_scope_returned_on_wrong_thread_or_substituted_before_handler_refuses(self):
        for foreground_only in (True, False):
            with self.subTest(foreground_only=foreground_only):
                allocation, listening, scope = self.pair()
                handler, refused = Mock(), Event()
                # Exercise the real owning ContextVar's cross-thread limit.
                # This marker is not a verified lock or owner.
                held = object()
                reset = service.LIFECYCLE_LOCK.set(held)
                try:

                    def observe(original, *, deadline):
                        if foreground_only:
                            if service.LIFECYCLE_LOCK.get() is not held:
                                refused.set()
                                return None
                        elif current_thread().name == "oc-box-browser-worker":
                            refused.set()
                            return object()
                        return scope

                    coordinator = self.coordinator(
                        allocation,
                        listening,
                        observe=observe,
                        native=handler,
                        manager=handler,
                    )
                    self.assertTrue(coordinator.start())
                    if not foreground_only:
                        peer = self.client(listening.prelisten.native)
                        self.assertEqual(peer.recv(1), b"")
                    self.assertTrue(refused.wait(2))
                    self.assertIs(
                        coordinator.drain_review().verdict, DrainReview.VERIFIED
                    )
                    handler.assert_not_called()
                    self.assertIsNone(allocation.listening_current(listening))
                finally:
                    service.LIFECYCLE_LOCK.reset(reset)

    def test_cross_role_socket_substitution_rejects_before_dispatch(self):
        allocation, listening, scope = self.pair()
        pair = listening.prelisten
        peer = self.client(pair.manager)
        accepted, address = pair.manager._socket.accept()
        self.addCleanup(accepted.close)
        accept = allocation._accept_for
        handler = Mock()

        def substitute(receipt, claimant, site):
            if site is pair.native:
                return accepted, address
            return accept(receipt, claimant, site)

        coordinator = self.coordinator(
            allocation,
            listening,
            observe=lambda *a, **k: scope,
            native=handler,
            manager=handler,
        )
        with patch.object(allocation, "_accept_for", side_effect=substitute):
            self.assertTrue(coordinator.start())
            self.assertEqual(peer.recv(1), b"")
            receipt = coordinator.drain_review()
        self.assertIs(receipt.native_acceptor, DrainReview.UNCONFIRMED)
        self.assertIs(receipt.workers, DrainReview.VERIFIED)
        self.assertTrue(receipt.sockets.confirmed)
        self.assertEqual(accepted.fileno(), -1)
        handler.assert_not_called()

    def test_listener_substitution_does_not_close_foreign_or_claim_verified_drain(self):
        allocation, listening, scope = self.pair()
        original = listening.prelisten.native._socket
        fd = original.fileno()
        with socket.socket() as foreign:
            foreign.bind(("127.0.0.1", 0))

            def observe(pair, *, deadline):
                os.dup2(foreign.fileno(), fd, inheritable=False)
                return scope

            coordinator = self.coordinator(
                allocation, listening, observe=observe, native=None, manager=None
            )
            try:
                self.assertFalse(coordinator.start())
                receipt = coordinator.drain_review()
                self.assertIs(receipt.native_acceptor, DrainReview.VERIFIED)
                self.assertIs(receipt.manager_acceptor, DrainReview.VERIFIED)
                self.assertIs(receipt.workers, DrainReview.VERIFIED)
                self.assertEqual(receipt.sockets, ports.CloseReview(False, True))
                self.assertIs(receipt.verdict, DrainReview.UNCONFIRMED)
                self.assertEqual(os.fstat(fd), os.fstat(foreign.fileno()))
            finally:
                if original.fileno() == fd:
                    original.detach()
                with suppress(OSError):
                    os.close(fd)

    def test_interruption_after_claim_still_retires_the_owned_listeners(self):
        allocation, listening, scope = self.pair()
        coordinator = self.coordinator(
            allocation,
            listening,
            observe=lambda *a, **k: scope,
            native=None,
            manager=None,
        )
        claim = allocation._claim_acceptors

        def interrupted(*args):
            self.assertTrue(claim(*args))
            raise KeyboardInterrupt()

        with (
            patch.object(allocation, "_claim_acceptors", side_effect=interrupted),
            self.assertRaises(KeyboardInterrupt),
        ):
            coordinator.start()
        self.assertIs(coordinator.drain_review().verdict, DrainReview.VERIFIED)
        self.assertFalse(coordinator.start())

    def test_ambiguous_starts_keep_exact_threads_without_dispatch_or_retry(self):
        for target in ("oc-box-browser-manager-acceptor", "oc-box-browser-worker"):
            with self.subTest(target=target):
                allocation, listening, scope = self.pair()
                handler = Mock()
                coordinator = self.coordinator(
                    allocation,
                    listening,
                    observe=lambda *a, **k: scope,
                    native=handler,
                    manager=handler,
                )
                start = Thread.start
                attempted = []

                def ambiguous(thread):
                    start(thread)
                    if thread.name == target:
                        attempted.append(thread)
                        raise RuntimeError("private synthetic detail")

                with patch.object(Thread, "start", ambiguous):
                    if target.endswith("acceptor"):
                        self.assertFalse(coordinator.start())
                    else:
                        self.assertTrue(coordinator.start())
                        self.assertEqual(
                            self.client(listening.prelisten.manager).recv(1), b""
                        )
                    receipt = coordinator.drain_review()
                self.assertIs(receipt.verdict, DrainReview.UNCONFIRMED)
                self.assertTrue(receipt.sockets.confirmed)
                handler.assert_not_called()
                self.assertFalse(coordinator.start())
                (thread,) = attempted
                self.assertFalse(thread.is_alive())
                if target.endswith("acceptor"):
                    self.assertIs(coordinator._manager.thread, thread)
                    self.assertIs(receipt.manager_acceptor, DrainReview.UNCONFIRMED)
                    self.assertIs(receipt.workers, DrainReview.VERIFIED)
                else:
                    ((use, row),) = coordinator._workers._workers.items()
                    self.assertIs(row.thread, thread)
                    self.assertEqual(use.stream.fileno(), -1)
                    self.assertIs(receipt.workers, DrainReview.UNCONFIRMED)

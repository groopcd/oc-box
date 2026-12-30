"""Transient kernel reservations only; no HTTP workers, DNS, or owner fixture."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from copy import copy, deepcopy
from dataclasses import replace
import errno
import os
import socket
import unittest
from unittest.mock import patch

from oc_box import web_manager_reservations as reservations
from oc_box import workspace_service as service


class DualReservationsTests(unittest.TestCase):
    def allocate(self):
        pair = reservations.DualReservations()
        self.addCleanup(pair.close)
        return pair

    def test_exact_independent_prelisten_ports_and_fresh_sibling_names(self):
        first, second = self.allocate(), self.allocate()
        pair, other = first.take(), second.take()
        self.assertIs(first.current(pair), pair)
        self.assertIsNone(first.current(other))
        self.assertNotEqual(pair.native.hostname, other.native.hostname)
        self.assertNotEqual(pair.native.address, pair.manager.address)
        self.assertNotEqual(pair.native._identity[1:], pair.manager._identity[1:])
        _, label, suffix = pair.native.hostname.split(".")
        self.assertRegex(label, r"\A[0-9a-f]{32}\Z")
        self.assertEqual(suffix, "localhost")
        for role, site in (
            (reservations.Role.NATIVE, pair.native),
            (reservations.Role.MANAGER, pair.manager),
        ):
            with self.subTest(role=role):
                self.assertIs(site.role, role)
                self.assertEqual(site.hostname, f"{role.value}.{label}.localhost")
                stamp, address = service._gateway_listener_snapshot(
                    site._socket, accepting=False
                )
                self.assertEqual((stamp, address), (site._identity, site.address))
                self.assertEqual(address[0], "127.0.0.1")
                self.assertEqual(site.origin, f"http://{site.hostname}:{address[1]}")
                with socket.socket() as contender, self.assertRaises(OSError) as exc:
                    contender.bind(address)
                self.assertEqual(exc.exception.errno, errno.EADDRINUSE)
                with socket.socket() as peer, self.assertRaises(ConnectionRefusedError):
                    peer.settimeout(1)
                    peer.connect(address)
        self.assertTrue(first.close().confirmed)
        self.assertIsNone(first.current(pair))
        for site in (pair.native, pair.manager):
            self.assertEqual(site._socket.fileno(), -1)
            with socket.socket() as contender:
                contender.bind(site.address)

    def test_claim_once_and_no_reconstructed_or_swapped_role_handle(self):
        allocation = self.allocate()
        for clone in (copy, deepcopy):
            with self.assertRaises(TypeError):
                clone(allocation)
        with ThreadPoolExecutor(max_workers=4) as executor:
            results = list(executor.map(lambda _: allocation.take(), range(8)))
        (pair,) = [claim for claim in results if claim is not None]
        self.assertIsNone(allocation.take())
        self.assertIsNone(allocation.current(replace(pair)))
        self.assertIsNone(
            allocation.current(replace(pair, native=pair.manager, manager=pair.native))
        )
        self.assertIs(allocation.current(pair), pair)

    def test_loss_of_either_role_permanently_fences_both(self):
        for role in ("native", "manager"):
            with self.subTest(role=role):
                allocation = self.allocate()
                pair = allocation.take()
                stream = getattr(pair, role)._socket
                stream.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                self.assertIsNone(allocation.current(pair))
                stream.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
                self.assertIsNone(allocation.current(pair))
                self.assertIsNone(allocation.take())
                self.assertTrue(allocation.close().confirmed)

    def test_out_of_band_listen_before_take_is_not_adopted(self):
        allocation = self.allocate()
        allocation._opened[reservations.Role.NATIVE][0].listen(1)
        self.assertIsNone(allocation.take())
        self.assertTrue(allocation.close().confirmed)

    def test_explicit_owner_loss_fence_before_and_after_claim(self):
        fresh = self.allocate()
        fresh.fence()
        self.assertIsNone(fresh.take())
        allocation = self.allocate()
        pair = allocation.take()
        allocation.fence()
        self.assertIsNone(allocation.current(pair))
        self.assertIsNone(allocation.take())
        self.assertTrue(fresh.close().confirmed)
        self.assertTrue(allocation.close().confirmed)

    def test_exact_close_does_not_close_a_reused_descriptor(self):
        allocation = self.allocate()
        pair = allocation.take()
        fd = pair.manager._socket.fileno()
        with socket.socket() as foreign:
            foreign.bind(("127.0.0.1", 0))
            os.dup2(foreign.fileno(), fd, inheritable=False)
            try:
                self.assertIsNone(allocation.current(pair))
                retired = allocation.close()
                self.assertTrue(retired.native)
                self.assertFalse(retired.manager)
                self.assertFalse(retired.confirmed)
                self.assertEqual(pair.native._socket.fileno(), -1)
                self.assertEqual(pair.manager._socket.fileno(), -1)
                self.assertEqual(os.fstat(fd), os.fstat(foreign.fileno()))
                self.assertIs(allocation.close(), retired)
            finally:
                if pair.manager._socket.fileno() == fd:
                    pair.manager._socket.detach()
                with suppress(OSError):
                    os.close(fd)

    def serving(self, **ports):
        """A listening pair, and the accept its workers use."""
        allocation = reservations.DualReservations(**ports)
        self.addCleanup(allocation.close)
        scope, workers = object(), object()
        listening = allocation.activate(
            allocation.take(),
            expected_scope=scope,
            recheck=lambda pair, deadline: scope,
        )
        self.assertTrue(allocation._claim_acceptors(listening, workers))

        def accept(site):
            return allocation._accept_for(listening, workers, site)

        return allocation, listening.prelisten, accept

    def test_the_port_of_an_ended_session_is_taken_again_but_not_from_a_listener(self):
        first, pair, accept = self.serving()
        ports = {}
        for site, name in ((pair.manager, "manager_port"), (pair.native, "native_port")):
            ports[name] = site.address[1]
            client = socket.create_connection(site.address)
            self.addCleanup(client.close)
            stream, _ = accept(site)
            stream.close()  # the server closes first, which holds the port a minute
        # While it serves, the port is nobody else's.
        with self.assertRaises(reservations.ReservationError):
            reservations.DualReservations(**ports)
        self.assertTrue(first.close().confirmed)
        service.preflight_port(ports["manager_port"])
        again, pair, _ = self.serving(**ports)
        with self.assertRaises(OSError):
            service.preflight_port(ports["manager_port"])
        self.assertEqual(pair.manager.address[1], ports["manager_port"])
        self.assertEqual(pair.native.address[1], ports["native_port"])
        self.assertTrue(again.close().confirmed)
        # A port that moves rather than refuses is kept too.
        hinted, pair, _ = self.serving(manager_port_hint=ports["manager_port"])
        self.assertEqual(pair.manager.address[1], ports["manager_port"])

    def test_a_reserved_port_is_not_shared_before_it_listens(self):
        first = self.allocate()
        port = first.take().manager.address[1]
        with self.assertRaises(reservations.ReservationError):
            reservations.DualReservations(manager_port=port)
        with socket.socket() as other, self.assertRaises(OSError):
            other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            other.bind(("127.0.0.1", port))

    def test_partial_reservation_refuses_and_closes_every_original_socket(self):
        snapshot = service._gateway_listener_snapshot
        for already_closed in (False, True):
            with self.subTest(already_closed=already_closed):
                captured = []

                def second_refuses(stream, *, accepting):
                    observed = snapshot(stream, accepting=accepting)
                    captured.append((stream, observed[1]))
                    if len(captured) == 2:
                        if already_closed:
                            stream.close()
                        raise OSError("private synthetic detail")
                    return observed

                with (
                    patch.object(
                        service,
                        "_gateway_listener_snapshot",
                        side_effect=second_refuses,
                    ),
                    self.assertRaises(reservations.ReservationError) as exc,
                ):
                    reservations.DualReservations()
                self.assertEqual(len(captured), 2)
                self.assertIs(exc.exception.cleanup_confirmed, not already_closed)
                self.assertNotIn("private synthetic detail", str(exc.exception))
                for stream, address in captured:
                    self.assertEqual(stream.fileno(), -1)
                    with socket.socket() as contender:
                        contender.bind(address)

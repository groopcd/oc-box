"""Kernel listen transition only: no owner attestation, acceptor, or browser."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from dataclasses import replace
import os
import socket
from threading import current_thread
import unittest
from unittest.mock import Mock, patch

from oc_box import web_manager_reservations as reservations
from oc_box import workspace_service as service


class ActivationTests(unittest.TestCase):
    def allocation(self):
        allocation = reservations.DualReservations()
        self.addCleanup(allocation.close)
        return allocation, allocation.take()

    def states(self, pair):
        return tuple(
            site._socket.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
            for site in (pair.native, pair.manager)
        )

    def assert_retired(self, allocation, pair, expected=(True, True)):
        for site in (pair.native, pair.manager):
            self.assertEqual(site._socket.fileno(), -1)
        result = allocation.close()
        self.assertEqual((result.native, result.manager), expected)
        self.assertIs(allocation.close(), result)
        self.assertIsNone(allocation.current(pair))
        self.assertIsNone(allocation.take())
        for site in (pair.native, pair.manager):
            if expected == (True, True):
                with socket.socket() as contender:
                    contender.bind(site.address)
        return result

    def test_exact_foreground_recheck_brackets_real_kernel_transition(self):
        allocation, pair = self.allocation()
        foreground, scope = current_thread(), object()
        calls = []

        def recheck(original, *, deadline):
            state = self.states(original)
            self.assertIs(original, pair)
            self.assertIs(current_thread(), foreground)
            self.assertIsNone(allocation.current(original))
            for index, site in enumerate((original.native, original.manager)):
                self.assertEqual(
                    service._gateway_listener_snapshot(
                        site._socket, accepting=bool(state[index])
                    ),
                    (site._identity, site.address),
                )
            calls.append((state, deadline))
            return scope

        with patch.object(socket.socket, "accept") as accept:
            listening = allocation.activate(pair, expected_scope=scope, recheck=recheck)
            accept.assert_not_called()
        self.assertEqual([state for state, _ in calls], [(0, 0), (1, 1)])
        self.assertEqual(calls[0][1], calls[1][1])
        self.assertIs(listening.prelisten, pair)
        self.assertIs(allocation.listening_current(listening), listening)
        self.assertIsNone(allocation.listening_current(replace(listening)))
        self.assertIsNone(allocation.current(pair))
        with self.assertRaises(reservations.ActivationError) as again:
            allocation.activate(pair, expected_scope=scope, recheck=recheck)
        self.assertIsNone(again.exception.retirement)
        self.assertIs(allocation.listening_current(listening), listening)
        self.assertTrue(allocation.close().confirmed)
        self.assert_retired(allocation, pair)
        self.assertIsNone(allocation.listening_current(listening))

    def test_wrong_pair_and_nonforeground_cannot_invoke_recheck_or_consume(self):
        allocation, pair = self.allocation()
        other, foreign = self.allocation()
        scope = object()
        check = Mock(return_value=scope)
        for invalid in (foreign, replace(pair), replace(pair, native=pair.manager)):
            with self.assertRaises(reservations.ActivationError) as exc:
                allocation.activate(invalid, expected_scope=scope, recheck=check)
            self.assertIsNone(exc.exception.retirement)
        with ThreadPoolExecutor(max_workers=1) as executor:
            attempt = executor.submit(
                allocation.activate, pair, expected_scope=scope, recheck=check
            )
            with self.assertRaises(reservations.ActivationError) as background:
                attempt.result(timeout=3)
        self.assertIsNone(background.exception.retirement)
        check.assert_not_called()
        self.assertEqual(self.states(pair), (0, 0))
        self.assertIs(other.current(foreign), foreign)
        self.assertIs(allocation.current(pair), pair)

    def test_scope_identity_and_deadline_refusal_at_both_barriers(self):
        for barrier in (1, 2):
            for loss in ("changed scope", "expired deadline"):
                with self.subTest(barrier=barrier, loss=loss):
                    allocation, pair = self.allocation()
                    scope, clock, states = object(), [5.0], []

                    def recheck(original, *, deadline):
                        states.append(self.states(original))
                        if len(states) == barrier:
                            if loss == "changed scope":
                                return object()
                            clock[0] = deadline
                        return scope

                    with (
                        patch.object(reservations, "monotonic", lambda: clock[0]),
                        self.assertRaises(reservations.ActivationError) as exc,
                    ):
                        allocation.activate(
                            pair, expected_scope=scope, recheck=recheck, timeout=1
                        )
                    self.assertEqual(states, [(0, 0), (1, 1)][:barrier])
                    self.assertIs(
                        exc.exception.retirement, self.assert_retired(allocation, pair)
                    )

    def test_partial_listen_failure_closes_both_and_has_no_postcheck_or_retry(self):
        allocation, pair = self.allocation()
        scope = object()
        check = Mock(return_value=scope)
        listen = socket.socket.listen
        attempted = []

        def second_refuses(stream, backlog):
            attempted.append(stream)
            if stream is pair.manager._socket:
                self.assertEqual(self.states(pair), (1, 0))
                raise OSError("private synthetic detail")
            return listen(stream, backlog)

        with (
            patch.object(socket.socket, "listen", second_refuses),
            self.assertRaises(reservations.ActivationError) as exc,
        ):
            allocation.activate(pair, expected_scope=scope, recheck=check)
        self.assertEqual(attempted, [pair.native._socket, pair.manager._socket])
        self.assertNotIn("private synthetic detail", str(exc.exception))
        self.assertIs(exc.exception.retirement, self.assert_retired(allocation, pair))
        with self.assertRaises(reservations.ActivationError):
            allocation.activate(pair, expected_scope=scope, recheck=check)
        check.assert_called_once()

    def test_deadline_after_first_listen_refuses_before_second_syscall(self):
        allocation, pair = self.allocation()
        scope, clock = object(), [5.0]
        check = Mock(return_value=scope)
        listen, attempted = socket.socket.listen, []

        def late(stream, backlog):
            attempted.append(stream)
            listen(stream, backlog)
            clock[0] = 6.0

        with (
            patch.object(socket.socket, "listen", late),
            patch.object(reservations, "monotonic", lambda: clock[0]),
            self.assertRaises(reservations.ActivationError) as exc,
        ):
            allocation.activate(pair, expected_scope=scope, recheck=check, timeout=1)
        self.assertEqual(attempted, [pair.native._socket])
        check.assert_called_once_with(pair, deadline=6.0)
        self.assertIs(exc.exception.retirement, self.assert_retired(allocation, pair))

    def test_foreground_check_can_fence_while_outside_state_lock(self):
        allocation, pair = self.allocation()
        scope = object()
        calls = []

        with ThreadPoolExecutor(max_workers=1) as executor:

            def recheck(original, *, deadline):
                calls.append(self.states(original))
                if len(calls) == 2:
                    executor.submit(allocation.fence).result(timeout=2)
                    self.assertEqual(original.native._socket.fileno(), -1)
                    self.assertEqual(original.manager._socket.fileno(), -1)
                return scope

            with self.assertRaises(reservations.ActivationError) as exc:
                allocation.activate(pair, expected_scope=scope, recheck=recheck)
        self.assertEqual(calls, [(0, 0), (1, 1)])
        self.assertIs(exc.exception.retirement, self.assert_retired(allocation, pair))

    def test_descriptor_substitution_at_final_barrier_reports_partial_cleanup(self):
        allocation, pair = self.allocation()
        scope = object()
        fd = pair.manager._socket.fileno()
        with socket.socket() as foreign:
            foreign.bind(("127.0.0.1", 0))

            def recheck(original, *, deadline):
                if self.states(original) == (1, 1):
                    os.dup2(foreign.fileno(), fd, inheritable=False)
                return scope

            try:
                with self.assertRaises(reservations.ActivationError) as exc:
                    allocation.activate(pair, expected_scope=scope, recheck=recheck)
                retired = self.assert_retired(allocation, pair, (True, False))
                self.assertIs(exc.exception.retirement, retired)
                self.assertIn("cleanup could not be verified", str(exc.exception))
                self.assertEqual(os.fstat(fd), os.fstat(foreign.fileno()))
            finally:
                if pair.manager._socket.fileno() == fd:
                    pair.manager._socket.detach()
                with suppress(OSError):
                    os.close(fd)

    def test_interrupt_and_observed_listening_role_loss_retire_originals(self):
        allocation, pair = self.allocation()
        scope = object()
        with self.assertRaises(KeyboardInterrupt):
            allocation.activate(
                pair,
                expected_scope=scope,
                recheck=Mock(side_effect=(scope, KeyboardInterrupt())),
            )
        self.assert_retired(allocation, pair)
        allocation, pair = self.allocation()
        listening = allocation.activate(
            pair, expected_scope=scope, recheck=Mock(return_value=scope)
        )
        pair.manager._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.assertIsNone(allocation.listening_current(listening))
        self.assert_retired(allocation, pair)

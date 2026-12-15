"""Original guest proof on real synthetic locks, children and loopback sockets."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from contextvars import Context
from copy import copy
from dataclasses import replace
import fcntl
import json
import socket
import subprocess
import sys
from threading import Event
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from oc_box import web_manager_owner as manager
from oc_box import web_manager_reservations as ports
from oc_box import web_studio_guest_owner as guest
from oc_box import workspace_control, workspace_service as service
from oc_box.web_guest_worker_drain import DrainReview
from test_web_studio_guest_owner import GuestOwnerFixture


class OwnerObserverTests(GuestOwnerFixture, unittest.TestCase):
    def original(self, stack):
        child = stack.enter_context(
            subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    "import sys; sys.stdin.buffer.read()",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env={},
            )
        )
        return self.seal(stack, child=child), child

    def allocation(self, stack):
        allocation = ports.DualReservations()
        stack.callback(allocation.close)
        return allocation, allocation.take()

    def connect(self, stack, site):
        return stack.enter_context(socket.create_connection(site.address, timeout=4))

    def test_only_exact_original_foreground_can_mint_one_bound_observer(self):
        with ExitStack() as stack:
            owner, _ = self.original(stack)
            allocation, pair = self.allocation(stack)
            duplicate, foreign_pair = self.allocation(stack)
            opts = {"native": None, "manager": None}
            forged = SimpleNamespace(current=Mock(return_value=owner.current()))
            for args in (
                (forged, allocation, pair),
                (copy(owner), allocation, pair),
                (owner, duplicate, pair),
                (owner, allocation, replace(pair)),
            ):
                with self.assertRaises(guest.GuestOwnerError):
                    manager.bind_owner(*args, **opts)
            forged.current.assert_not_called()
            with self.assertRaises(guest.GuestOwnerError):
                Context().run(manager.bind_owner, owner, allocation, pair, **opts)
            with ThreadPoolExecutor(max_workers=1) as executor:
                work = executor.submit(
                    manager.bind_owner, owner, allocation, pair, **opts
                )
                with self.assertRaises(guest.GuestOwnerError):
                    work.result(timeout=3)
            coordinator = manager.bind_owner(owner, allocation, pair, **opts)
            self.assertIs(coordinator._listening.prelisten, pair)
            self.assertIs(coordinator._listening._scope, owner.current())
            wrong = replace(coordinator._listening)
            self.podman.reset_mock()
            self.assertIsNone(coordinator._observe(wrong, deadline=monotonic() + 1))
            self.podman.assert_not_called()
            with self.assertRaises(guest.GuestOwnerError):
                manager.bind_owner(owner, duplicate, foreign_pair, **opts)
            self.assertIsNone(duplicate.current(foreign_pair))
            self.assertTrue(duplicate.close().confirmed)
            self.assertIs(
                allocation.listening_current(coordinator._listening),
                coordinator._listening,
            )
            # A mint in the right context is not authority to start later
            # from that same thread without the original foreground context.
            self.assertFalse(Context().run(coordinator.start))
            self.assertTrue(coordinator.drain_review().sockets.confirmed)
            self.assertIsNone(allocation.listening_current(coordinator._listening))

    def test_workers_recheck_real_proof_without_foreground_context_or_commands(self):
        with ExitStack() as stack:
            owner, child = self.original(stack)
            allocation, pair = self.allocation(stack)
            observed = []

            def handler(site, use):
                observed.append(
                    (site, owner._in_original_scope(), service.LIFECYCLE_LOCK.get())
                )
                use.stream.settimeout(1)
                use.stream.sendall(site.role.value.encode())

            coordinator = manager.bind_owner(
                owner, allocation, pair, native=handler, manager=handler
            )
            reading = coordinator._observe
            receipt = coordinator._listening
            self.podman.reset_mock()
            with ThreadPoolExecutor(max_workers=1) as executor:
                work = executor.submit(reading, receipt, deadline=monotonic() + 1)
                self.assertIs(work.result(timeout=3), receipt._scope)
            self.podman.assert_called_once()
            inspection = self.podman.call_args
            self.assertEqual(
                inspection.args, ("container", "inspect", receipt._scope.container_id)
            )
            self.assertIs(inspection.kwargs["env"], owner._engine_env)
            self.assertGreater(inspection.kwargs["timeout"], 0)
            self.assertLessEqual(inspection.kwargs["timeout"], 1)
            self.assertTrue(owner._in_original_scope())
            self.assertTrue(coordinator.start())
            stack.callback(coordinator.drain_review)
            for site in (pair.native, pair.manager):
                with self.connect(stack, site) as peer, peer.makefile("rb") as stream:
                    self.assertEqual(stream.read(), site.role.value.encode())
            self.assertEqual(
                observed, [(pair.native, False, None), (pair.manager, False, None)]
            )
            self.assertIs(coordinator.drain_review().verdict, DrainReview.VERIFIED)
            self.assertIsNone(child.poll())
            self.assertTrue(owner._in_original_scope())
            self.assertTrue(
                all(call.args == inspection.args for call in self.podman.call_args_list)
            )

    def test_observation_deadline_does_not_parallelize_or_revive_the_proof(self):
        with ExitStack() as stack:
            owner, _ = self.original(stack)
            allocation, pair = self.allocation(stack)
            coordinator = manager.bind_owner(
                owner, allocation, pair, native=None, manager=None
            )
            reading, receipt = coordinator._observe, coordinator._listening
            entered, release = Event(), Event()
            original_inspect = self.podman.side_effect

            def slow(*args, **kwargs):
                entered.set()
                release.wait(2)
                return original_inspect(*args, **kwargs)

            self.podman.side_effect = slow
            stack.callback(setattr, self.podman, "side_effect", original_inspect)
            self.podman.reset_mock()
            with ThreadPoolExecutor(max_workers=2) as executor:
                first = executor.submit(reading, receipt, deadline=monotonic() + 3)
                try:
                    self.assertTrue(entered.wait(2))
                    second = executor.submit(
                        reading, receipt, deadline=monotonic() + 0.1
                    )
                    self.assertIsNone(second.result(timeout=1))
                finally:
                    release.set()
                self.assertIsNone(first.result(timeout=3))
            self.assertIsNone(reading(receipt, deadline=monotonic() + 1))
            self.podman.assert_called_once()

    def test_observed_stop_child_flock_or_run_loss_fences_both_original_roles(self):
        for loss in ("stop", "stop during inspect", "child", "flock", "run"):
            with self.subTest(loss=loss), ExitStack() as stack:
                self.token = workspace_control.capture(self.path)
                self.owner = service.Owner(
                    self.owner.box, self.path, self.data, guest_stop_token=self.token
                )
                owner, child = self.original(stack)
                allocation, pair = self.allocation(stack)
                entered = {site.role: Event() for site in (pair.native, pair.manager)}

                def hold(site, use):
                    use.stream.settimeout(4)
                    entered[site.role].set()
                    use.stream.recv(1)

                coordinator = manager.bind_owner(
                    owner, allocation, pair, native=hold, manager=hold
                )
                self.assertTrue(coordinator.start())
                stack.callback(coordinator.drain_review)
                peers = [
                    self.connect(stack, site) for site in (pair.native, pair.manager)
                ]
                self.assertTrue(all(signal.wait(3) for signal in entered.values()))
                if loss == "stop":
                    workspace_control.request_stop(self.path)
                elif loss == "child":
                    child.stdin.close()
                    child.wait(timeout=3)
                elif loss == "flock":
                    fcntl.flock(owner._lock_file, fcntl.LOCK_UN)
                    self.assertTrue(owner._in_original_scope())  # Context is not proof.
                else:
                    original_inspect = self.podman.side_effect

                    recorded = Event()

                    def inspect(*args, **options):
                        result = original_inspect(*args, **options)
                        if loss == "stop during inspect":
                            if not recorded.is_set():
                                workspace_control.request_stop(self.path)
                                recorded.set()
                            return result
                        out = options["stdout"]
                        out.seek(0)
                        payload = json.load(out)
                        payload[0]["State"]["StartedAt"] = "2026-02-01T04:05:07Z"
                        out.seek(0)
                        out.truncate()
                        out.write(json.dumps(payload).encode())
                        return result

                    self.podman.side_effect = inspect
                    stack.callback(
                        setattr, self.podman, "side_effect", original_inspect
                    )
                for peer in peers:
                    self.assertEqual(peer.recv(1), b"")
                report = coordinator.drain_review()
                self.assertTrue(report.sockets.confirmed)
                self.assertIs(report.verdict, DrainReview.VERIFIED)
                self.assertIsNone(owner.current())
                self.assertIsNone(allocation.listening_current(coordinator._listening))
                if loss == "stop during inspect":
                    self.assertTrue(recorded.is_set())
                if loss != "child":
                    self.assertIsNone(child.poll())

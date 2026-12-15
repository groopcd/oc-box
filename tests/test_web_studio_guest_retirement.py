"""Post-drain scope checks with synthetic inspect/listener and a local pipe child."""

from contextlib import ExitStack
from contextvars import copy_context
from dataclasses import replace
import os
import select
import socket
import struct
import subprocess
import sys
from threading import Event
from time import monotonic
import unittest
from unittest.mock import MagicMock, Mock, patch

from oc_box import web_guest_worker_drain as worker_drain
from oc_box import web_studio_guest_durable_fence as fence
from oc_box import web_studio_guest_gateway as gateway
from oc_box import web_studio_guest_owner as guest_owner
from oc_box import web_studio_guest_owner_coordinator as coordinator
from oc_box import workspace_control, workspace_service as service
from test_web_studio_guest_owner import GuestOwnerFixture, wire


Review = gateway._PostDrainReview
Drain = worker_drain.DrainReview


class PostDrainTests(GuestOwnerFixture, unittest.TestCase):
    def setUp(self):
        private_env = patch.dict(
            os.environ, {"HOME": "/synthetic/home", "PATH": os.defpath}, clear=True
        )
        private_env.start()
        self.addCleanup(private_env.stop)
        super().setUp()

    def harness(self, stack, *, raw=0, hold_accept=False, coordinated=False):
        stack.enter_context(self.owner.box.workspace_lock(self.path))
        proof = self.owner._guest_proof = guest_owner.GuestOwnerProof(
            self.owner, self.token
        )
        with workspace_control.admission(self.path):
            proof.before_spawn()
            child = self.owner.child = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    "import sys\n"
                    f"sys.stdout.buffer.write({wire()!r})\n"
                    "sys.stdout.buffer.flush()\n"
                    "raise SystemExit(7 if not sys.stdin.buffer.read() else 8)\n",
                ],
                env={},
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
            )

        def finish_test_child():
            # Only the test owns this local stand-in, not the result under test.
            with child.stdin, child.stdout:
                child.stdin.close()
                self.assertEqual(child.wait(timeout=3), 7)

        stack.callback(finish_test_child)
        self.assertTrue(select.select([child.stdout], [], [], 3)[0])
        self.owner.connection = proof.seal(os.read(child.stdout.fileno(), 4096))
        self.owner.publish(None)

        relay = gateway._ManagedGateway(proof)
        entered, resume = Event(), Event()
        fake = Mock()
        fake.fileno.return_value = 41
        stamp = (41, 5, 6)

        def close():
            fake.fileno.return_value = -1

        def accept():
            entered.set()
            if hold_accept and not resume.wait(3):
                raise AssertionError("test accept not released")
            relay._fenced.wait(0.05)
            raise TimeoutError

        fake.accept.side_effect = accept
        fake.close.side_effect = close

        def reserve(inner, *, managed):
            if coordinated:
                self.assertIs(
                    fence.lookup(self.path, self.data["id"]).phase, fence.Phase.ARMED
                )
            inner.listener = fake
            inner._listener_proof = service._GatewayListenerProof(
                inner, probe_only=False, managed=managed
            )
            return inner._listener_proof

        stack.enter_context(
            patch.object(service.Gateway, "_reserve_listener", new=reserve)
        )
        stack.enter_context(
            patch.object(
                service,
                "_gateway_listener_snapshot",
                return_value=(stamp, ("127.0.0.1", 23001)),
            )
        )
        stack.enter_context(
            patch.object(service, "_gateway_socket_identity", return_value=stamp)
        )
        stack.enter_context(
            patch.object(
                service.socket, "socket", side_effect=AssertionError("no sockets")
            )
        )
        if coordinated:
            run = coordinator.ForegroundGuestRun(relay)
            self.assertIs(
                run.arm_gateway(deadline=monotonic() + 3),
                coordinator.Step.ARMED_BEFORE_GATEWAY,
            )
        self.assertTrue(relay.start())

        def finish_test_acceptor():
            # Only settle the fake listener thread; never retry the verdict.
            relay._fence()
            resume.set()
            relay._acceptor.join(timeout=3)
            self.assertFalse(relay._acceptor.is_alive())

        stack.callback(finish_test_acceptor)
        self.assertTrue(entered.wait(3))
        if coordinated:
            return run, relay, child, resume
        holder = gateway._RetainedRunResult(relay)
        holder.capture(raw)
        return holder, relay, child, resume

    def assert_owner_retained(self, child):
        self.assertIs(self.owner.child, child)
        self.assertFalse(self.owner.closing)
        self.assertFalse(child.stdin.closed)
        self.assertIsNone(child.poll())

    def test_guest_owner_entry_withholds_both_ordinary_credential_carriers(self):
        with ExitStack() as stack:
            stack.enter_context(self.owner.box.workspace_lock(self.path))
            rx, tx = os.pipe()
            stack.callback(os.close, tx)
            output = stack.enter_context(os.fdopen(rx, "rb"))
            os.write(tx, wire())
            child = Mock(stdout=output)
            child.poll.return_value = None
            command = self.owner.box.ContainerCommand(["unused"], {})
            with (
                patch.object(
                    guest_owner.GuestOwnerProof, "worker_command", return_value=command
                ),
                patch.object(service.subprocess, "Popen", return_value=child),
                patch.object(
                    service.socket,
                    "socket",
                    side_effect=AssertionError("no controller"),
                ),
            ):
                self.assertIs(self.owner.__enter__(), self.owner)
            stack.callback(self.owner.errors.__exit__, None, None, None)
            self.owner.publish(None)
            proof = self.owner._guest_proof
            self.assertIsNone(service.live_connection())
            self.assertTrue(self.owner._guest_control_withheld(proof))
            for action in ("info", "attach"):
                with self.subTest(action=action):
                    stream = MagicMock()
                    stream.getsockopt.return_value = struct.pack(
                        "3i", os.getpid(), os.getuid(), os.getgid()
                    )
                    with patch.object(
                        service,
                        "read_control",
                        return_value={"action": action, "workspace": self.data["id"]},
                    ) as read:
                        self.owner.handle(stream)
                    read.assert_not_called()
                    stream.sendall.assert_not_called()
                    stream.__exit__.assert_called_once()
            with self.assertRaisesRegex(self.owner.box.BoxError, "original work fence"):
                self.owner.wait_clients()
            self.assertFalse(self.owner.closing)
            self.assertIs(proof.current(), proof._identity)

    def test_coordinator_arms_before_gateway_and_only_admits_read_only_review(self):
        with ExitStack() as stack:
            run, relay, child, resume = self.harness(
                stack, coordinated=True, hold_accept=True
            )
            pending = run.review_exit(-15, deadline=monotonic() + 3, join_timeout=0.01)
            self.assertIs(pending.step, coordinator.Step.WAITING)
            self.assertEqual(pending.raw, -15)
            self.assertIsNone(pending.identity)
            self.assert_owner_retained(child)
            resume.set()
            with patch.object(service, "api") as native:
                review = run.review_exit(-15, deadline=monotonic() + 3)
            native.assert_not_called()
            self.assertIs(review.step, coordinator.Step.READ_ONLY_NATIVE)
            self.assertEqual(review.raw, -15)
            self.assertIs(review.identity, relay._binding.identity)
            self.assertIs(
                review.history_refusal,
                coordinator.NativeHistoryRefusal.LIVE_QUEUE_AND_CLAIMS_UNVERIFIED,
            )
            self.assertIs(
                fence.lookup(self.path, self.data["id"]).phase, fence.Phase.ARMED
            )
            self.assert_owner_retained(child)
            # There is no cached grant from which to authorize a later action.
            second = run.review_exit(-15, deadline=monotonic() + 3)
            self.assertIs(second.step, coordinator.Step.RETAIN_ORIGINAL)
            self.assertIsNone(second.identity)
            self.assertIsNone(second.history_refusal)

    def test_work_fence_requires_exact_registered_worker_and_original_context(self):
        with ExitStack() as stack:
            left, right = socket.socketpair()
            stack.enter_context(left)
            stack.enter_context(right)
            run, relay, child, _ = self.harness(stack, coordinated=True)
            release, registered, retired = Event(), Event(), Event()

            def finish_work():
                release.set()
                relay._workers.close(timeout=3)

            stack.callback(finish_work)

            def work(use):
                activity = relay._workers.admit(use, wake=lambda: None)
                if activity is not None:
                    registered.set()
                    if release.wait(3) and relay._workers.complete(
                        use, activity, confirmed=True
                    ):
                        retired.set()

            with patch.object(service.socket, "socket", type(left)):
                # The mocked listener uses no real browser transport. Charge
                # the local socket/controlled activity to its actual registry.
                self.assertTrue(relay._workers.dispatch(left, work))
            self.assertTrue(registered.wait(3))
            deadline = monotonic() + 3
            clone = copy_context()
            self.assertIs(
                clone.run(run.review_exit, 0, deadline=deadline).step,
                coordinator.Step.RETAIN_ORIGINAL,
            )
            self.assertIs(
                run.review_exit(0, deadline=deadline, join_timeout=0.01).step,
                coordinator.Step.WAITING,
            )
            self.assertIsNone(run.work_fenced(deadline=deadline))
            self.assert_owner_retained(child)
            release.set()
            result = run.review_exit(0, deadline=deadline)
            self.assertTrue(retired.is_set())
            self.assertIs(result.step, coordinator.Step.READ_ONLY_NATIVE)
            with patch.object(service.socket, "socket", type(right)):
                self.assertFalse(relay._workers.dispatch(right, work))
            self.assertIsNone(clone.run(run.work_fenced, deadline=deadline))
            self.assertIs(run.work_fenced(deadline=deadline), result.identity)
            with patch.object(self.owner, "token", object(), create=True):
                self.assertIsNone(run.work_fenced(deadline=deadline))
            self.assertIsNone(run.work_fenced(deadline=deadline))
            self.assert_owner_retained(child)

    def test_coordinator_retains_when_stop_changes_after_positive_post_drain_probe(
        self,
    ):
        with ExitStack() as stack:
            run, _, child, _ = self.harness(stack, coordinated=True)
            review_owner = run._result.review_post_drain
            latest = None

            def stop_after_review():
                nonlocal latest
                outcome = review_owner()
                self.assertIs(outcome, Review.OWNER_VERIFIED)
                latest = workspace_control.request_stop(self.path)
                return outcome

            with patch.object(
                run._result, "review_post_drain", side_effect=stop_after_review
            ):
                result = run.review_exit(0, deadline=monotonic() + 3)
            self.assertIs(result.step, coordinator.Step.RETAIN_ORIGINAL)
            self.assertEqual(result.raw, 0)
            self.assertIsNone(result.identity)
            self.assertIsNone(result.history_refusal)
            self.assertIsNotNone(latest)
            self.assertTrue(workspace_control.unchanged(self.path, latest))
            self.assertTrue(fence.lookup(self.path, self.data["id"]).stop_requested)
            self.assert_owner_retained(child)

    def test_only_exact_verified_drain_admits_a_fresh_owner_observation(self):
        with ExitStack() as stack:
            holder, relay, child, resume = self.harness(
                stack, raw=-15, hold_accept=True
            )
            original = service.LIFECYCLE_LOCK.get()
            self.assertIs(holder.review_post_drain(), Review.REFUSED)
            self.assertIs(holder.observe(join_timeout=0.01), Drain.WAITING)
            self.assertIs(holder.review_post_drain(), Review.WAITING)
            self.assert_owner_retained(child)
            resume.set()
            self.assertIs(holder.observe(), Drain.VERIFIED)

            self.podman.reset_mock()
            self.assertIs(holder.review_post_drain(), Review.OWNER_VERIFIED)
            self.podman.assert_called_once()
            self.assertEqual(
                self.podman.call_args.args[-1], relay._binding.identity.container_id
            )
            self.assertEqual(holder.raw, -15)
            self.assertIs(service.LIFECYCLE_LOCK.get(), original)
            self.assertTrue(workspace_control.unchanged(self.path, self.token))
            self.assert_owner_retained(child)  # Scope proof is not an EOF command.

    def test_stop_after_drain_is_revocation_and_is_not_consumed(self):
        with ExitStack() as stack:
            holder, _, child, _ = self.harness(stack)
            self.assertIs(holder.observe(), Drain.VERIFIED)
            self.assertIs(holder.review_post_drain(), Review.OWNER_VERIFIED)
            self.podman.reset_mock()
            latest = workspace_control.request_stop(self.path)
            self.assertIs(holder.review_post_drain(), Review.REVOKED)
            self.assertIs(holder.review_post_drain(), Review.REVOKED)
            self.podman.assert_not_called()
            self.assertTrue(workspace_control.unchanged(self.path, latest))
            self.assert_owner_retained(child)

    def test_stop_published_during_original_inspect_is_revocation(self):
        with ExitStack() as stack:
            holder, _, child, _ = self.harness(stack)
            self.assertIs(holder.observe(), Drain.VERIFIED)
            inspect = self.podman.side_effect

            def stop_during_inspect(*args, **kwargs):
                workspace_control.request_stop(self.path)
                return inspect(*args, **kwargs)

            self.podman.side_effect = stop_during_inspect
            self.assertIs(holder.review_post_drain(), Review.REVOKED)
            self.assertFalse(workspace_control.unchanged(self.path, self.token))
            self.assert_owner_retained(child)

    def test_persistent_start_uncertainty_is_not_stop_revocation_or_clearance(self):
        with ExitStack() as stack:
            holder, _, child, _ = self.harness(stack)
            self.assertIs(holder.observe(), Drain.VERIFIED)
            with workspace_control.admission(self.path):
                workspace_control.mark_uncertain(self.path)
            self.podman.reset_mock()
            self.assertIs(holder.review_post_drain(), Review.UNCONFIRMED)
            self.podman.assert_not_called()
            with self.assertRaisesRegex(
                workspace_control.ControlError, "uncertain-control"
            ):
                workspace_control.require_certain(self.path)
            self.assert_owner_retained(child)

    def test_changed_run_and_interrupted_check_are_sticky_not_retried(self):
        for interruption in (False, True):
            with self.subTest(interruption=interruption):
                # Each harness needs its own original Owner/claim.
                self.owner = service.Owner(
                    self.owner.box, self.path, self.data, guest_stop_token=self.token
                )
                with ExitStack() as stack:
                    holder, relay, child, _ = self.harness(stack)
                    self.assertIs(holder.observe(), Drain.VERIFIED)
                    identity = relay._binding.identity
                    arguments = (
                        {"side_effect": KeyboardInterrupt}
                        if interruption
                        else {
                            "return_value": (
                                identity.container_id,
                                "different generation",
                            )
                        }
                    )
                    with patch.object(
                        guest_owner.web_named_protocol, "_running_instance", **arguments
                    ) as observe:
                        self.assertIs(holder.review_post_drain(), Review.UNCONFIRMED)
                        self.assertIs(holder.review_post_drain(), Review.UNCONFIRMED)
                        observe.assert_called_once()
                    self.assertIs(holder.review_post_drain(), Review.UNCONFIRMED)
                    self.assert_owner_retained(child)

    def test_copied_binding_or_replaced_scope_refuses_even_if_restored(self):
        for replacement in ("binding", "lock", "holder", "worker"):
            with self.subTest(replacement=replacement):
                self.owner = service.Owner(
                    self.owner.box, self.path, self.data, guest_stop_token=self.token
                )
                with ExitStack() as stack:
                    holder, relay, child, _ = self.harness(stack)
                    self.assertIs(holder.observe(), Drain.VERIFIED)
                    self.podman.reset_mock()
                    with ExitStack() as changed:
                        if replacement == "binding":
                            changed.enter_context(
                                patch.object(relay, "_binding", replace(relay._binding))
                            )
                        elif replacement == "lock":
                            lock = service.LIFECYCLE_LOCK
                            token = lock.set(tuple(list(lock.get())))
                            changed.callback(lock.reset, token)
                        elif replacement == "holder":
                            changed.enter_context(
                                patch.object(relay, "_retained_result", object())
                            )
                        else:
                            changed.enter_context(
                                patch.object(self.owner, "child", object())
                            )
                        self.assertIs(holder.review_post_drain(), Review.REFUSED)
                    self.assertIs(holder.review_post_drain(), Review.REFUSED)
                    self.podman.assert_not_called()
                    self.assert_owner_retained(child)

    def test_unknown_raw_exit_cannot_be_upgraded_by_exact_transport(self):
        with ExitStack() as stack:
            holder, _, child, _ = self.harness(stack, raw=None)
            self.assertIs(holder.observe(), Drain.VERIFIED)
            self.podman.reset_mock()
            self.assertIs(holder.review_post_drain(), Review.UNCONFIRMED)
            self.assertIsNone(holder.raw)
            self.podman.assert_not_called()
            self.assert_owner_retained(child)

    def test_unconfirmed_transport_cannot_admit_an_owner_inspection(self):
        with ExitStack() as stack:
            holder, relay, child, _ = self.harness(stack)
            relay._failed.set()
            self.assertIs(holder.observe(), Drain.UNCONFIRMED)
            self.podman.reset_mock()
            self.assertIs(holder.review_post_drain(), Review.UNCONFIRMED)
            self.podman.assert_not_called()
            self.assert_owner_retained(child)

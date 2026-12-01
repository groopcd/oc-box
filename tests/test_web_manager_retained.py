"""Verify the new outer lock boundary without replaying browser pairing."""

from contextlib import ExitStack
import fcntl
import socket
import subprocess
import sys
from threading import Thread
import unittest
from unittest.mock import patch

from oc_box import web_manager_foreground as foreground
from oc_box import web_manager_retained as retained
from oc_box import web_studio_guest_owner as guest, workspace_service as service
from oc_box.web_guest_worker_drain import DrainReview
from test_web_studio_guest_owner import GuestOwnerFixture, wire


class RetainedStudioTests(GuestOwnerFixture, unittest.TestCase):
    def test_interrupted_launch_holds_original_lock_until_explicit_verified_release(
        self,
    ):
        scope = retained.prepare(self.owner)

        def lock_is_held():
            self.assertIsNone(service.LIFECYCLE_LOCK.get())
            self.assertIsNone(service.live_connection())
            with self.path.with_name("lock").open("a+") as other:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)

        with ExitStack() as fixture:

            def publish(owner):
                self.assertIs(owner, self.owner)
                proof = owner._guest_proof = guest.GuestOwnerProof(owner, self.token)
                # This subprocess models only the worker's EOF/reap boundary.
                child = subprocess.Popen(
                    [
                        sys.executable,
                        "-I",
                        "-B",
                        "-c",
                        "import select, sys; select.select([sys.stdin], [], [], 5)",
                    ],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                )
                fixture.callback(child.wait, timeout=6)
                fixture.callback(child.stdout.close)
                fixture.callback(child.stdin.close)
                owner.child = child
                owner.connection = proof.seal(wire())
                owner.token = service.CONNECTION.set(owner.connection)
                listener = owner.listener = fixture.enter_context(
                    socket.socket(socket.AF_UNIX)
                )
                listener.bind(str(owner.address))
                owner.address.chmod(0o600)
                owner.bound = True
                listener.listen(1)
                listener.settimeout(0.1)
                owner.thread = Thread(target=owner.serve, daemon=True)
                owner.thread.start()
                owner.publish(None)
                return proof

            proof = scope.in_foreground(publish)
            lock_file = proof._lock_file
            lock_is_held()
            with self.assertRaisesRegex(
                self.owner.box.BoxError, "explicit foreground release"
            ):
                with ExitStack() as ordinary:
                    ordinary.callback(self.owner.shutdown)
                    with patch.object(
                        foreground, "_terminal", side_effect=KeyboardInterrupt
                    ):
                        run = scope.launch(
                            mode=foreground.Mode.READ_ONLY_2_4_1,
                            capabilities=frozenset({foreground.Capability.STATUS}),
                        )
                    self.assertIs(run.outcome, foreground.Outcome.INTERRUPTED)
            lock_is_held()
            with self.assertRaisesRegex(
                self.owner.box.BoxError, "explicit foreground release"
            ):
                self.owner.wait_clients()
            self.assertFalse(self.owner.closing)
            self.assertIsNone(self.owner.child.returncode)
            self.assertIs(self.owner._retained_studio, scope)

            # The prior transport tests establish the producer; here only its
            # pending verdict is synthetic, and it must not unwind this lock.
            with patch.object(type(run), "retire", return_value=DrainReview.WAITING):
                self.assertEqual(
                    scope.release(),
                    retained.Release(DrainReview.WAITING, "browser-drain"),
                )
            lock_is_held()
            self.assertFalse(lock_file.closed)
            self.assertIs(run, proof._foreground_studio)
            self.assertIsNone(self.owner.child.returncode)

            self.assertEqual(
                scope.release(), retained.Release(DrainReview.VERIFIED, "released")
            )
            self.assertEqual(self.owner.child.returncode, 0)
            self.assertFalse(self.owner.thread.is_alive())
            self.assertFalse(self.owner.address.exists())
            self.assertTrue(lock_file.closed)
            self.assertIsNone(self.owner._retained_studio)
            with self.path.with_name("lock").open("a+") as other:
                fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)

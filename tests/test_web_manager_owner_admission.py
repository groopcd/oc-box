"""Manager-first owner boundary: no browser, routes, or native pairing."""

from contextlib import ExitStack
import unittest
from unittest.mock import patch

from oc_box import runtime_safeguard
from oc_box import workspace_control, workspace_service as service
from guest_owner_fixture import GuestOwnerFixture


class ManagerOwnerAdmissionTests(GuestOwnerFixture, unittest.TestCase):
    def test_guest_owner_refuses_the_existing_guarded_startup_contract(self):
        with self.owner.box.workspace_lock(self.path):
            # Only the presence of the guarded context is relevant to the
            # refusal; this marker is not a fake successful runtime admission.
            guard = runtime_safeguard._ACTIVE.set(object())
            try:
                with patch.object(service.subprocess, "Popen") as spawn:
                    with self.assertRaisesRegex(
                        self.owner.box.BoxError,
                        "This workspace owner cannot supply Studio guest proof",
                    ):
                        self.owner.__enter__()
                    spawn.assert_not_called()
            finally:
                runtime_safeguard._ACTIVE.reset(guard)
        self.assertIsNone(self.owner._guest_proof)

    def test_original_owner_loss_retires_the_sealed_proof(self):
        for loss in ("stop", "owner"):
            with self.subTest(loss=loss), ExitStack() as stack:
                self.token = workspace_control.capture(self.path)
                self.owner = service.Owner(
                    self.owner.box, self.path, self.data, guest_stop_token=self.token
                )
                proof = self.seal(stack)
                ident = proof.current()
                if loss == "stop":
                    workspace_control.request_stop(self.path)
                else:
                    child = self.owner.child
                    self.owner.child = None
                if loss == "owner":
                    self.assertIsNot(proof.current(), ident)
                    self.owner.child = child
                self.assertIsNot(proof.current(), ident)


if __name__ == "__main__":
    unittest.main()

"""Manager-first owner boundary: no browser, routes, or native pairing."""

from contextlib import ExitStack
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from oc_box import runtime_safeguard
from oc_box import web_manager_access as access
from oc_box import web_manager_join as join
from oc_box import web_studio_guest as guest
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

    def test_manager_join_does_not_verify_pairing_after_original_owner_loss(self):
        for loss in ("stop", "owner"):
            with self.subTest(loss=loss), ExitStack() as stack:
                self.token = workspace_control.capture(self.path)
                self.owner = service.Owner(
                    self.owner.box, self.path, self.data, guest_stop_token=self.token
                )
                proof = self.seal(stack)
                ident = proof.current()
                # Exercise only the old isolated-IP Join refusal, not sibling
                # admission. No callback can supply pairing or approval.
                scope = access.ManagerScope(
                    ident.workspace_id,
                    ident.generation,
                    ident.container_id,
                    "http://127.0.0.1:2",
                    "http://127.0.0.2:1",
                )
                expires = monotonic() + 60
                native, browser = (
                    join.NativePairing(scope, expires),
                    guest.GuestGrant(expires),
                )

                def observe_owner():
                    return scope if proof.current() is ident else None

                observe_browser, verify, confirm = Mock(), Mock(), Mock()
                coordinator = join.ManagerJoin(
                    scope,
                    native,
                    browser,
                    capabilities=frozenset({access.Capability.STATUS}),
                    observe_owner=observe_owner,
                    observe_browser=observe_browser,
                    verify_pairing=verify,
                    confirm_local=confirm,
                )
                if loss == "stop":
                    workspace_control.request_stop(self.path)
                else:
                    child = self.owner.child
                    self.owner.child = None
                self.assertFalse(
                    coordinator.request_review(native, origin=scope.native_origin)
                )
                if loss == "owner":
                    self.owner.child = child
                self.assertIsNone(observe_owner())
                self.assertIsNone(coordinator.take_review())
                for callback in (observe_browser, verify, confirm):
                    callback.assert_not_called()


if __name__ == "__main__":
    unittest.main()

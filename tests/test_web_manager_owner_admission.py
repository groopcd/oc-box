"""Manager-first composition boundary: no browser, routes, or native pairing."""

from contextlib import ExitStack
from contextvars import Context
import secrets
from threading import Event
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from oc_box import runtime_safeguard
from oc_box import web_guest_worker_drain as worker_drain
from oc_box import web_manager_access as access
from oc_box import web_manager_join as join
from oc_box import web_sessions
from oc_box import web_studio_guest as guest
from oc_box import web_studio_guest_binding as binding
from oc_box import web_studio_guest_ingress as ingress
from oc_box import workspace_control, workspace_service as service
from test_web_studio_guest_owner import GuestOwnerFixture


class ManagerOwnerAdmissionTests(GuestOwnerFixture, unittest.TestCase):
    def reserve(self, stack, proof):
        gateway = service.Gateway(
            self.owner.box, proof.pinned_data(), self.owner.connection
        )
        listener = gateway._reserve_listener(managed=True)
        stack.callback(listener._close_original)
        return gateway, listener

    def managed(self, stack):
        proof = self.seal(stack)
        gateway, listener = self.reserve(stack, proof)
        options = {"fenced": Event(), "workers": worker_drain.AcceptedWorkers()}
        # A context lacking the original foreground lease cannot spend the claim.
        with self.assertRaises(binding.GuestBindingError):
            Context().run(binding._bind_managed, gateway, listener, proof, **options)
        original = binding._bind_managed(gateway, listener, proof, **options)
        self.assertIsNone(listener.origin(gateway, listening=True))
        # Use the real kernel transition, without starting either Gateway acceptor.
        gateway.listener.listen(1)
        listener._mark_listening(gateway)
        self.assertIs(original.current(), original.native.binding)
        self.assertTrue(original.lease_current())
        gateway.url = original.native.binding.origin
        return original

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

    def test_actual_managed_gateway_cannot_supply_a_sibling_manager_join_scope(self):
        with ExitStack() as stack:
            original = self.managed(stack)
            manager_gateway, manager_listener = self.reserve(stack, original.owner)
            with self.assertRaises(binding.GuestBindingError):
                binding._bind_managed(
                    manager_gateway,
                    manager_listener,
                    original.owner,
                    fenced=Event(),
                    workers=worker_drain.AcceptedWorkers(),
                )
            # The second port can be a real kernel listener, but it does not
            # inherit owner authority and the current ManagerScope rejects the
            # two sibling authorities (even with the exact original lease IDs).
            manager_gateway.listener.listen(1)
            manager_listener._mark_listening(manager_gateway)
            self.assertNotEqual(original.listener._address, manager_listener._address)
            label = secrets.token_hex(16)
            native = f"native.{label}.localhost:{original.listener._address[1]}"
            manager = f"manager.{label}.localhost:{manager_listener._address[1]}"
            ident = original.identity
            with self.assertRaises(access.ManagerAccessError):
                access.ManagerScope(
                    ident.workspace_id,
                    ident.generation,
                    ident.container_id,
                    "http://" + native,
                    "http://" + manager,
                )
            literal = original.native.binding.authority

            def guest_head(host, origin):
                return (
                    f"POST / HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{origin}"
                ).encode("ascii")

            self.assertEqual(
                ingress._head(original.native.binding, guest_head(literal, literal))[
                    :2
                ],
                ("POST", "/"),
            )
            for role, host, origin in (
                ("aliased Host", native, literal),
                ("aliased Host and Origin", native, native),
                ("manager Origin", literal, manager),
            ):
                with self.subTest(role=role):
                    raw = guest_head(host, origin)
                    with self.assertRaises(ingress.GuestRequestError):
                        ingress._head(original.native.binding, raw)
                    stream, child = Mock(), Mock()
                    request = (
                        f"GET {web_sessions.SCRIPT} HTTP/1.1\r\nHost: {host}\r\n"
                        f"Origin: http://{origin}\r\n\r\n"
                    ).encode("ascii")
                    self.assertTrue(
                        web_sessions.respond(original.gateway, stream, child, request)
                    )
                    self.assertTrue(
                        stream.sendall.call_args.args[0].startswith(b"HTTP/1.1 401")
                    )
                    child.stdin.write.assert_not_called()

    def test_manager_join_does_not_verify_pairing_after_original_owner_or_listener_loss(
        self,
    ):
        for loss in ("stop", "owner", "listener"):
            with self.subTest(loss=loss), ExitStack() as stack:
                self.token = workspace_control.capture(self.path)
                self.owner = service.Owner(
                    self.owner.box, self.path, self.data, guest_stop_token=self.token
                )
                original = self.managed(stack)
                ident = original.identity
                # Exercise only the old isolated-IP Join refusal, not sibling
                # admission. No callback can supply pairing or approval.
                scope = access.ManagerScope(
                    ident.workspace_id,
                    ident.generation,
                    ident.container_id,
                    original.native.binding.origin,
                    "http://127.0.0.2:1",
                )
                expires = monotonic() + 60
                native, browser = (
                    join.NativePairing(scope, expires),
                    guest.GuestGrant(expires),
                )

                def observe_owner():
                    if original.current() is original.native.binding:
                        return scope
                    return None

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
                elif loss == "owner":
                    child = self.owner.child
                    self.owner.child = None
                else:
                    original.listener._close_original()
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

from dataclasses import replace
from threading import Event, Thread
import unittest
from unittest.mock import Mock, patch

from oc_box import web_manager_access as manager
from oc_box.web_admission import BrowserSession
from oc_box.web_manager_access import GuestGrant


class ManagerAccessTests(unittest.TestCase):
    def setUp(self):
        self.scope = manager.ManagerScope(
            "1" * 32,
            "2" * 32,
            "3" * 64,
            "http://127.0.0.1:8123",
            "http://127.0.0.2:8124",
        )
        self.browser = GuestGrant(expires_at=25)
        self.other_browser = BrowserSession("synthetic", 29, "hidden", "private-cookie")
        self.owner = Mock(return_value=self.scope)
        self.session = Mock(side_effect=lambda browser: browser)
        self.access = manager.ManagerAccess(
            self.scope, observe_owner=self.owner, observe_browser=self.session
        )
        clock = patch.object(manager, "monotonic", return_value=10)
        self.now = clock.start()
        self.addCleanup(clock.stop)

    def issue(self, browser=None, capability=manager.Capability.STATUS):
        return self.access.approve(
            self.browser if browser is None else browser, frozenset({capability})
        )

    def require(self, grant, **kwargs):
        return self.access.require(
            grant,
            **{
                "browser": self.browser,
                "origin": self.scope.manager_origin,
                "capability": manager.Capability.STATUS,
                **kwargs,
            },
        )

    def test_manager_origin_is_not_just_another_native_port(self):
        for origin in (
            self.scope.native_origin,
            "http://127.0.0.1:8124",
            "http://127.0.0.2:08124",
            "http://127.0.0.2:65536",
            "https://127.0.0.2:8124",
            "http://127.0.0.2:8124/",
            "http://localhost:8124",
        ):
            with (
                self.subTest(origin=origin),
                self.assertRaises(manager.ManagerAccessError),
            ):
                replace(self.scope, manager_origin=origin)

    def test_exact_grant_and_capability_no_implicit_widening(self):
        grant = self.issue()
        self.assertIs(self.require(grant), self.scope)
        with self.assertRaises(manager.ManagerAccessError):
            self.issue(capability=manager.Capability.STORAGE)
        for changed in (
            {"capability": manager.Capability.TERMINAL_CONTROL},
            {"capability": "status"},
            {"origin": self.scope.native_origin},
            {"origin": "http://127.0.0.2:8125"},
            {"browser": replace(self.browser)},
            {"browser": self.other_browser},
        ):
            self.owner.reset_mock()
            with (
                self.subTest(changed=changed),
                self.assertRaises(manager.ManagerAccessError),
            ):
                self.require(grant, **changed)
            self.owner.assert_not_called()
        with self.assertRaises(manager.ManagerAccessError):
            self.require(replace(grant))
        with self.assertRaises(manager.ManagerAccessError):
            self.access.approve(self.browser, frozenset({"status"}))

    def test_expiry_and_reauthorization_does_not_revive_a_stale_grant(self):
        grant = self.issue()
        self.now.return_value = 25
        with self.assertRaises(manager.ManagerAccessError):
            self.require(grant)
        renewed = GuestGrant(expires_at=50)
        fresh = self.issue(renewed, manager.Capability.LOGS)
        self.assertIs(
            self.require(fresh, browser=renewed, capability=manager.Capability.LOGS),
            self.scope,
        )
        with self.assertRaises(manager.ManagerAccessError):
            self.require(grant, browser=renewed)

    def test_only_the_open_studio_terminal_grant_outlasts_the_manager_timeout(self):
        browser = GuestGrant(expires_at=10 + 12 * 3600)
        self.assertEqual(self.issue(browser).expires_at, 10 + manager._TTL)
        scope = object.__new__(manager.AttachedTerminalScope)
        access = manager.ManagerAccess(
            scope, observe_owner=lambda: scope, observe_browser=self.session
        )
        grant = access.approve(
            browser, frozenset({manager.Capability.TERMINAL_CONTROL})
        )
        self.assertEqual(grant.expires_at, browser.expires_at)

    def test_cookie_liveness_and_independent_revocation(self):
        first = self.issue()
        other = self.issue(self.other_browser)
        self.assertNotIn("private-cookie", repr(other))
        self.session.side_effect = lambda browser: (
            None if browser is self.browser else browser
        )
        with self.assertRaises(manager.ManagerAccessError):
            self.require(first)
        self.session.side_effect = lambda browser: browser
        with self.assertRaises(manager.ManagerAccessError):
            self.require(first)
        with self.assertRaises(manager.ManagerAccessError):
            self.issue()
        self.assertIs(self.require(other, browser=self.other_browser), self.scope)
        self.assertTrue(self.access.revoke(other))
        self.assertFalse(self.access.revoke(other))

    def test_replaced_owner_fences_entire_profile_even_if_it_returns(self):
        grant = self.issue()
        self.owner.return_value = replace(self.scope)
        with self.assertRaises(manager.ManagerAccessError):
            self.require(grant)
        self.owner.return_value = self.scope
        with self.assertRaises(manager.ManagerAccessError):
            self.require(grant)
        with self.assertRaises(manager.ManagerAccessError):
            self.issue(self.other_browser)

    def test_capacity_never_evicts_latched_revocation_early(self):
        grants = [self.issue(GuestGrant(expires_at=25)) for _ in range(16)]
        self.assertTrue(self.access.revoke(grants[0]))
        with self.assertRaises(manager.ManagerAccessError):
            self.issue(GuestGrant(expires_at=50))
        self.now.return_value = 25
        fresh = GuestGrant(expires_at=50)
        self.assertIs(self.require(self.issue(fresh), browser=fresh), self.scope)
        with self.assertRaises(manager.ManagerAccessError):
            self.require(grants[0], browser=grants[0].browser)

    def test_revocation_during_observation_prevents_dispatch(self):
        grant = self.issue()
        checking, release = Event(), Event()
        results = []

        def delayed():
            checking.set()
            if not release.wait(5):
                raise TimeoutError
            return self.scope

        def observe():
            try:
                results.append(self.require(grant))
            except manager.ManagerAccessError:
                results.append(None)

        self.owner.side_effect = delayed
        worker = Thread(target=observe)
        worker.start()
        try:
            self.assertTrue(checking.wait(5))
            self.assertTrue(self.access.revoke(grant))
        finally:
            release.set()
            worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(results, [None])

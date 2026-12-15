"""Check that installed actions consume only their measured Xorg loan."""

from contextlib import contextmanager
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tools.studio_installed_fixture import foreground_clicks as clicks


class ForegroundClicksTests(unittest.TestCase):
    @contextmanager
    def scoped(self, role):
        host = object()
        browser = object()
        tab = SimpleNamespace(_url="http://synthetic.localhost/studio")
        endpoint = object.__new__(clicks.broker.ActorActionBroker)
        deadline = monotonic() + 10
        action_deadline = deadline - 2
        target = SimpleNamespace(window=0x40002, root_x=20, root_y=40)
        scope = SimpleNamespace(target=target, devices=(2, 4))
        placement = SimpleNamespace(scope=scope)
        log = []

        @contextmanager
        def bind(chosen, viewed, *, session, action_role, point, deadline, **kwargs):
            self.assertEqual(
                (chosen, viewed, session, action_role, point),
                (browser, tab, "c12", role, (20, 40)),
            )
            self.assertGreater(deadline, monotonic())
            self.assertEqual(
                kwargs,
                {"native_origin": "native", "root": "sesRoot"}
                if role in clicks._ORIGINAL
                else {},
            )
            log.append("measured")
            yield placement
            log.append("unbound")

        @contextmanager
        def loan(channel, held, *, deadline):
            self.assertIs(channel, endpoint)
            self.assertIs(held, placement)
            self.assertGreater(deadline / clicks._NS, monotonic())
            log.append("lent")
            yield action_deadline
            log.append("retired")

        with (
            patch.object(clicks.measured, "bind_click_scope", side_effect=bind),
            patch.object(clicks.broker.ActorActionBroker, "loan", new=loan),
        ):
            driver = clicks.ForegroundClicks(
                endpoint,
                host,
                browser,
                tab,
                session="c12",
                native_origin="native",
                root="sesRoot",
            )
            yield driver, log, deadline, action_deadline

    def test_original_send_uses_measured_point_devices_and_broker_deadline(self):
        with self.scoped("primary_original_open_code") as (
            driver,
            log,
            deadline,
            cutoff,
        ):
            case = SimpleNamespace(_phase="primary")

            def route(*args, **kwargs):
                self.assertEqual(log, ["measured", "lent"])
                self.assertEqual(
                    args, (driver._foreground, driver._browser, driver._tab)
                )
                self.assertEqual(
                    kwargs,
                    {
                        "manager_url": driver._tab._url,
                        "session": "c12",
                        "window": 0x40002,
                        "point": (20, 40),
                        "deadline": cutoff,
                        "devices": (2, 4),
                    },
                )
                log.append("send")
                return "routed"

            case.route_original_send = route
            self.assertEqual(
                driver.send(
                    case, "primary_original_open_code", (20, 40), deadline=deadline
                ),
                "routed",
            )
            self.assertEqual(log, ["measured", "lent", "send", "retired", "unbound"])
            case._phase = "delivered"
            with self.assertRaises(clicks.actor.delivery.DeliveryUnverified):
                driver.send(
                    case, "primary_original_open_code", (20, 40), deadline=deadline
                )

    def test_archive_must_belong_to_the_exact_foreground_and_tab(self):
        with self.scoped("workspace-restore") as (driver, log, deadline, cutoff):
            case = SimpleNamespace(
                foreground=driver._foreground,
                _tab=object(),
                _operation="workspace-restore",
                _stock_browser=driver._browser,
                request_restore=Mock(),
            )
            with self.assertRaises(clicks.actor.delivery.DeliveryUnverified):
                driver.archive(case, "workspace-restore", (20, 40), deadline=deadline)
            self.assertFalse(log)
            case._tab = driver._tab
            driver.archive(case, "workspace-restore", (20, 40), deadline=deadline)
            case.request_restore.assert_called_once_with(
                session="c12",
                window=0x40002,
                point=(20, 40),
                deadline=cutoff,
                xi2_devices=(2, 4),
            )

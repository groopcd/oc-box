"""Inert wire and target checks for the Studio XTEST actor; no display."""

from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import socket
from struct import pack, unpack_from
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tools.studio_installed_fixture import stock_browser, stock_window
from tools.studio_installed_fixture import x11_collect as x11, x11_delivery as delivery
from tools.studio_installed_fixture import x11_input as actor
from test_studio_x11_collect import Peer, _auth, _COOKIE, _setup
from test_studio_x11_delivery import _CONTEXT, _TARGET, _reply


_XTEST = 150
_PRESS_RELEASE = (
    bytes.fromhex("960209000401")
    + bytes(30)
    + bytes.fromhex("960209000501")
    + bytes(30)
    + bytes.fromhex("2b000100")
)


def _due():
    return monotonic() + 10


def _ref(label):
    return ":1.2", f"/org/a11y/atspi/accessible/{label}"


_DOC, _MAIN, _CHAT, _SEND = map(_ref, ("document", "main", "chat", "send"))
_AX_SOCKET = Path("/run/user/example/at-spi/bus")
_BUS_ID = "a" * 32
_CONTROL = stock_window.SendControl(_AX_SOCKET, _BUS_ID, _DOC, _SEND)


class ActorPeer(Peer):
    """Keep actual actor parsing and writes; emulate only the remote endpoint."""

    def close(self):
        super().close()
        if self.server.fault == "close uncertainty":
            raise OSError("synthetic transport cleanup uncertainty")

    def sendall(self, request):
        major, minor = request[:2]
        server = self.server
        if self.authenticated and (major, minor) == (_XTEST, 2):
            server.writes.append(request)
            assert request == _PRESS_RELEASE
            server.acted = True
            if server.fault == "partial write":
                raise TimeoutError("synthetic transport uncertainty")
            self.sequence += 2
            if server.fault == "xtest error":
                self.buffer.extend(pack("<BBH28x", 0, 10, self.sequence - 1))
            return super().sendall(request[-4:])

        xtest_extension = major == 98 and request[8:].rstrip(b"\0") == b"XTEST"
        if not self.authenticated or not (xtest_extension or major in (_XTEST, 3, 117)):
            return super().sendall(request)
        self.sequence += 1
        if xtest_extension:
            data = _reply(
                self.sequence, 0, bytes((server.fault != "missing xtest", _XTEST))
            )
        elif major == _XTEST:
            assert request == bytes.fromhex("9600020002000200")
            version = 1 if server.fault == "unknown xtest" else 2
            data = _reply(self.sequence, 2, pack("<H", version))
        elif major == 3:
            assert unpack_from("<I", request, 4)[0] == _TARGET.window
            mask = 0 if server.fault == "no core selection" else 12
            values = pack("<IH12xBBI", 43, 1, 2, 0, 50)
            data = _reply(self.sequence, 0, values, pack("<IIH2x", mask, 0, 0))
        else:
            buttons = b"\3\2\1\0" if server.fault == "remapped primary" else b"\1\2\3\0"
            data = _reply(self.sequence, 3, b"", buttons)
        self.buffer.extend(data)


class XTestWireTests(unittest.TestCase):
    def test_exact_core_button_batch_and_ordered_reply_on_inert_socketpair(self):
        client, peer = socket.socketpair()
        with client, peer:
            peer.settimeout(1)
            peer.sendall(
                _setup(_CONTEXT - 1) + _reply(3, 0, pack("<I", _TARGET.window))
            )
            wire = x11._Wire(client, _COOKIE, _due())
            auth = peer.recv(48, socket.MSG_WAITALL)
            self.assertEqual(len(auth), 48)
            self.assertTrue(auth.endswith(b"MIT-MAGIC-COOKIE-1\0\0" + _COOKIE))
            actor._press_release(wire, _XTEST, _due())
            self.assertEqual(
                peer.recv(len(_PRESS_RELEASE), socket.MSG_WAITALL), _PRESS_RELEASE
            )
            self.assertEqual(wire.sequence, 3)


class ScopedActorTests(unittest.TestCase):
    @contextmanager
    def fixture(self, fault=None, *, control=_CONTROL):
        server = SimpleNamespace(
            fault=fault,
            writes=[],
            trace=[],
            acted=False,
            peer=(55, os.getuid(), os.getgid()),
        )
        raw = ActorPeer(server, "actor", _CONTEXT - 1)
        browser = object.__new__(stock_browser.StockBrowser)
        browser._binding = browser._navigation_started = True
        browser._home, browser._desktop = Path("/fixture-home"), {}
        binding = object.__new__(stock_window._WindowBinding)
        binding._anchors = SimpleNamespace(bus_id=_BUS_ID, document=_DOC)
        binding._bus = (_AX_SOCKET, (1, 2))
        binding._child = SimpleNamespace(pid=_TARGET.pid)
        states = (1 << stock_window._SHOWING) | (1 << stock_window._VISIBLE)
        enabled = (1 << stock_window._ENABLED) | (1 << stock_window._SENSITIVE)
        children = {_DOC: [_MAIN], _MAIN: [_CHAT], _CHAT: [_SEND]}
        markup = {
            _MAIN: {"tag": "main"},
            _CHAT: {"tag": "section", "id": "studio-chat"},
            _SEND: {"tag": "button", "class": "send"},
        }
        roles = {_MAIN: "landmark", _CHAT: "section", _SEND: "push button"}
        names = {_CHAT: "Chat", _SEND: "Send"}
        read = Mock()
        read.bus_id.return_value = _BUS_ID
        read.children.side_effect = children.__getitem__
        read.name.side_effect = names.__getitem__
        read.role.side_effect = roles.__getitem__
        read.markup.side_effect = markup.__getitem__
        read.state.side_effect = lambda _: states if server.acted else states | enabled

        def query(*args):
            self.assertEqual(args[:3], ("call", _DOC, "org.a11y.atspi.Component"))
            if args[3] == "GetExtents":
                self.assertEqual(args[4:], (b"(iiii)", "u", "0"))
                return b"0 0 100 100"
            self.assertEqual(
                args[3:], ("GetAccessibleAtPoint", b"(so)", "iiu", "34", "56", "0")
            )
            hit = _SEND
            if server.fault == "wrong hit" or (
                server.acted and server.fault == "changed hit"
            ):
                hit = _ref("other")
            return f'"{hit[0]}" "{hit[1]}"'.encode()

        read._query.side_effect = query

        @contextmanager
        def pinned(_binding, *, deadline):
            self.assertIs(_binding, binding)
            self.assertGreater(deadline, monotonic())
            yield read

        def connect(files, path, _deadline):
            self.assertEqual(path, Path("/tmp/.X11-unix/X0"))
            files.callback(raw.close)
            return raw

        def session(_session, _display, _deadline, *, server_pid=None):
            self.assertIn(server_pid, (None, server.peer[0]))
            return (
                "moved" if server.acted and server.fault == "changed seat" else "seat"
            )

        with TemporaryDirectory() as work, ExitStack() as stack:
            auth = Path(work).resolve() / ".Xauthority"
            auth.write_bytes(_auth())
            auth.chmod(0o600)
            env = {"DISPLAY": ":0", "XAUTHORITY": str(auth), "XDG_SESSION_TYPE": "x11"}
            if fault == "wayland":
                env["WAYLAND_DISPLAY"] = "wayland-0"
            for obj, name, args in (
                (
                    stock_browser.StockBrowser,
                    "check_current",
                    {"return_value": _TARGET.pid},
                ),
                (stock_window._WindowBinding, "recheck", {}),
                (stock_window._WindowBinding, "_pinned_read", {"new": pinned}),
                (stock_browser, "_environment", {"return_value": env}),
                (x11, "_login_session", {"side_effect": session}),
                (x11, "_connect", {"side_effect": connect}),
                (x11, "_Server", {"return_value": Mock(peer=server.peer)}),
            ):
                stack.enter_context(patch.object(obj, name, **args))

            def arm():
                return actor.arm_chat_send(
                    browser,
                    binding,
                    control,
                    session="c12",
                    window=_TARGET.window,
                    point=(34, 56),
                    deadline=_due(),
                )

            yield server, raw, read, arm

    def test_one_click_on_prebound_send_no_invitation_or_delivery_claim(self):
        with (
            self.fixture() as (server, raw, read, arm),
            patch.object(x11, "collect_click") as collect,
        ):
            with arm() as dispatch:
                # The button is disabled by the test peer after the batch.
                self.assertIsNone(dispatch())
                with self.assertRaisesRegex(
                    delivery.DeliveryUnverified, "action-unavailable"
                ):
                    dispatch()
                with self.assertRaises(delivery.DeliveryUnverified), arm():
                    self.fail("Concurrent actor was armed")
            self.assertTrue(raw.closed)
            self.assertEqual(server.writes, [_PRESS_RELEASE])
            self.assertEqual(read._query.call_count, 6)  # viewport + hit, three samples
            collect.assert_not_called()
            read.do_action.assert_not_called()

    def test_unknown_mode_scope_and_mapping_refuse_before_dispatch(self):
        for fault in (
            "wayland",
            "wrong pid",
            "wrong leaf",
            "wrong hit",
            "no core selection",
            "remapped primary",
            "missing xtest",
            "unknown xtest",
        ):
            with (
                self.subTest(fault=fault),
                self.fixture(fault) as (server, raw, _, arm),
            ):
                with self.assertRaises(delivery.DeliveryUnverified), arm():
                    self.fail("Unsupported target was armed")
                self.assertFalse(server.writes)
                self.assertEqual(raw.closed, fault != "wayland")
        stale = stock_window.SendControl(_AX_SOCKET, _BUS_ID, _DOC, _ref("replacement"))
        with self.fixture(control=stale) as (server, _, _, arm):
            with self.assertRaises(delivery.DeliveryUnverified), arm():
                self.fail("Unmatched accessibility control was armed")
            self.assertFalse(server.writes)

    def test_recheck_refuses_changed_target_and_spends_dispatch(self):
        with self.fixture() as (server, raw, _, arm):
            with arm() as dispatch:
                server.fault = "wrong leaf"
                with self.assertRaisesRegex(
                    delivery.DeliveryUnverified, "pointer-target-unverified"
                ):
                    dispatch()
                server.fault = None
                with self.assertRaisesRegex(
                    delivery.DeliveryUnverified, "action-unavailable"
                ):
                    dispatch()
            self.assertTrue(raw.closed)
            self.assertFalse(server.writes)

    def test_post_write_uncertainty_never_reissues_a_press(self):
        for fault in ("partial write", "xtest error", "changed hit", "changed seat"):
            with (
                self.subTest(fault=fault),
                self.fixture(fault) as (server, raw, _, arm),
            ):
                with arm() as dispatch:
                    with self.assertRaisesRegex(
                        actor.ClickUnconfirmed, "click-unconfirmed"
                    ):
                        dispatch()
                    with self.assertRaisesRegex(
                        delivery.DeliveryUnverified, "action-unavailable"
                    ):
                        dispatch()
                self.assertTrue(raw.closed)
                self.assertEqual(server.writes, [_PRESS_RELEASE])

    def test_expired_or_closed_actor_never_writes(self):
        with self.fixture() as (server, raw, _, arm):
            with (
                arm() as dispatch,
                patch.object(x11, "monotonic", return_value=_due() + 30),
            ):
                with self.assertRaisesRegex(delivery.DeliveryUnverified, "deadline"):
                    dispatch()
            self.assertTrue(raw.closed)
            self.assertFalse(server.writes)

        with self.fixture() as (server, raw, _, arm):
            with arm() as dispatch:
                pass
            with self.assertRaisesRegex(
                delivery.DeliveryUnverified, "action-unavailable"
            ):
                dispatch()
            self.assertTrue(raw.closed)
            self.assertFalse(server.writes)

    def test_close_uncertainty_after_a_processed_batch_is_not_preflight_refusal(self):
        with self.fixture("close uncertainty") as (server, raw, _, arm):
            with self.assertRaisesRegex(actor.ClickUnconfirmed, "click-unconfirmed"):
                with arm() as dispatch:
                    dispatch()
            self.assertTrue(raw.closed)
            self.assertEqual(server.writes, [_PRESS_RELEASE])

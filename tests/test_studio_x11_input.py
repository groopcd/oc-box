"""Inert wire and target checks for the Studio XTEST actor; no display."""

from contextlib import contextmanager, ExitStack, nullcontext
import os
from pathlib import Path
import socket
from struct import pack, unpack_from
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from tools.studio_installed_fixture import stock_browser, stock_window
from tools.studio_installed_fixture import x11_collect as x11, x11_delivery as delivery
from tools.studio_installed_fixture import x11_input as actor
from test_studio_x11_collect import Peer, SyntheticServer, _auth, _COOKIE, _setup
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

            def arm(*, routed=False, original_path=None):
                placement = {
                    "session": "c12",
                    "window": _TARGET.window,
                    "point": (34, 56),
                    "deadline": _due(),
                }
                if original_path is not None:
                    tab = object.__new__(stock_window._ExistingTab)
                    tab._manager = binding
                    browser._binding = tab
                    original = actor._OriginalSend(
                        tab,
                        f"http://native.{'a' * 32}.localhost:9000",
                        "sesSynthetic",
                        original_path,
                    )
                    return actor.route_original_send(
                        browser, original, devices=(2, 4), **placement
                    )
                run = actor.route_chat_send if routed else actor.arm_chat_send
                return run(
                    browser,
                    binding,
                    control,
                    **placement,
                    **({"devices": (2, 4), "action_role": "primary"} if routed else {}),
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

    def test_routed_chat_spends_one_write_and_requires_trace_retirement(self):
        for outcome in ("verified", "refuse-arm", "lost-teardown"):
            with (
                self.subTest(outcome=outcome),
                self.fixture("no core selection") as (
                    server,
                    raw,
                    _,
                    arm,
                ),
            ):
                phases = []
                routed = actor.xorg_click_trace.RoutedClick(
                    _TARGET, (10, 20), 2, 4, 25, 26
                )

                @contextmanager
                def trace(
                    _server,
                    _wire,
                    target,
                    *,
                    xres_opcode,
                    device,
                    source,
                    arm_probe,
                    deadline,
                ):
                    self.assertEqual((target, device, source), (_TARGET, 2, 4))
                    self.assertIs(arm_probe.func, actor.xorg_click_loader.arm_probe)
                    self.assertEqual(arm_probe.keywords, {"action_role": "primary"})
                    if outcome == "refuse-arm":
                        raise delivery.DeliveryUnverified("synthetic refusal")
                    phases.append("armed")

                    @contextmanager
                    def window():
                        self.assertEqual(server.writes, [])
                        yield
                        self.assertEqual(server.writes, [_PRESS_RELEASE])
                        phases.append("ordered-click")

                    yield SimpleNamespace(dispatch_window=window, receipt=routed)
                    phases.append("retired")
                    if outcome == "lost-teardown":
                        raise delivery.DeliveryUnverified("synthetic teardown failure")

                with patch.object(
                    actor.xorg_click_trace, "collect_output_click", side_effect=trace
                ):
                    if outcome == "verified":
                        self.assertIs(arm(routed=True), routed)
                    else:
                        error = (
                            delivery.DeliveryUnverified
                            if outcome == "refuse-arm"
                            else actor.ClickUnconfirmed
                        )
                        with self.assertRaises(error):
                            arm(routed=True)
                self.assertTrue(raw.closed)
                if outcome == "refuse-arm":
                    self.assertEqual(server.writes, [])
                    self.assertEqual(phases, [])
                else:
                    self.assertEqual(server.writes, [_PRESS_RELEASE])
                    self.assertEqual(phases, ["armed", "ordered-click", "retired"])

    def test_original_requires_same_enabled_target_then_same_visible_iframe(self):
        path = ((_DOC, _ref("original")), (_ref("native_send"),), ())
        receipt = actor.xorg_click_trace.RoutedClick(_TARGET, (10, 20), 2, 4, 25, 26)

        @contextmanager
        def trace(*_args, **kwargs):
            self.assertEqual(
                kwargs["arm_probe"].keywords,
                {"action_role": "primary_original_open_code"},
            )
            yield SimpleNamespace(dispatch_window=nullcontext, receipt=receipt)

        for outcome in ("verified", "target-changed", "iframe-changed"):
            with (
                self.subTest(outcome=outcome),
                self.fixture("no core selection") as (server, raw, _, arm),
                patch.object(
                    actor.xorg_click_trace, "collect_output_click", side_effect=trace
                ),
                patch.object(
                    stock_window._ExistingTab,
                    "qualify_original_send",
                    side_effect=[
                        path,
                        path,
                        None if outcome == "target-changed" else path,
                    ],
                ) as qualify,
                patch.object(
                    stock_window._ExistingTab, "original_send_remains"
                ) as remains,
            ):
                if outcome == "verified":
                    self.assertIs(arm(original_path=path), receipt)
                elif outcome == "target-changed":
                    with self.assertRaisesRegex(
                        delivery.DeliveryUnverified, "target-changed"
                    ):
                        arm(original_path=path)
                else:
                    remains.side_effect = stock_window.WindowUnverified(
                        "synthetic iframe changed"
                    )
                    with self.assertRaises(actor.ClickUnconfirmed):
                        arm(original_path=path)
                self.assertEqual(
                    server.writes,
                    [] if outcome == "target-changed" else [_PRESS_RELEASE],
                )
                self.assertEqual(qualify.call_count, 3)
                self.assertEqual(remains.call_count, int(outcome != "target-changed"))
                self.assertTrue(raw.closed)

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

    def test_core_route_cannot_dispatch_while_a_scoped_trace_loan_is_active(self):
        with self.fixture() as (server, _, _, arm):
            actor_slot = actor.xorg_click_loader._ACTOR
            with arm() as dispatch:
                token = actor_slot.set(object())
                try:
                    with self.assertRaisesRegex(
                        delivery.DeliveryUnverified, "traced-action-required"
                    ):
                        dispatch()
                finally:
                    actor_slot.reset(token)
                with self.assertRaisesRegex(
                    delivery.DeliveryUnverified, "action-unavailable"
                ):
                    dispatch()
            self.assertFalse(server.writes)
        with self.fixture() as (server, _, _, arm):
            token = actor_slot.set(object())
            try:
                with (
                    self.assertRaisesRegex(
                        delivery.DeliveryUnverified, "traced-action-required"
                    ),
                    arm(),
                ):
                    self.fail("armed an untraced click during a reviewed trace window")
            finally:
                actor_slot.reset(token)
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


_CHOICE, _CHAT_TOGGLE, _ORIGINAL_TOGGLE, _REFRESH, _FRAME = map(
    _ref, ("choice", "chat_toggle", "original_toggle", "refresh", "frame_host")
)
_IFRAME, _NATIVE = map(_ref, ("iframe", "native_document"))
_LAUNCH, _NOTICE, _GATE, _PANELS = map(_ref, ("launch", "notice", "gate", "panels"))
_MANAGER_URL = f"http://manager.{'a' * 32}.localhost:8080/studio"
_ORIGIN = f"http://native.{'a' * 32}.localhost:8081"
_ROOT = "sesSynthetic"


class FirstPartyViewGestureTests(unittest.TestCase):
    @contextmanager
    def fixture(
        self,
        *,
        original=False,
        flattened=False,
        fault=None,
        core_delivery=True,
        return_to_chat=False,
        approve_panels=False,
    ):
        server = SyntheticServer(fault)
        server.writes = []
        server.peer = (55, os.getuid(), os.getgid())

        class ViewActorPeer(ActorPeer):
            def sendall(self, request):
                super().sendall(request)
                if request == _PRESS_RELEASE and core_delivery:
                    # The independent collector must already be armed.
                    server.gesture()

        raw = ViewActorPeer(server, "actor", 0x6000000)
        server.pending = iter((raw, server.control, server.data))
        browser = object.__new__(stock_browser.StockBrowser)
        browser._binding = browser._navigation_started = True
        browser._home, browser._desktop = Path("/fixture-home"), {}
        binding = object.__new__(stock_window._WindowBinding)
        binding._anchors = SimpleNamespace(bus_id=_BUS_ID, document=_DOC)
        binding._bus = (_AX_SOCKET, (1, 2))
        binding._child = SimpleNamespace(pid=_TARGET.pid)
        tab = object.__new__(stock_window._ExistingTab)
        tab._armed = tab._spent = True
        tab._manager, tab._child = binding, binding._child
        tab._url = _MANAGER_URL
        browser._binding = tab

        children = {
            _DOC: [_MAIN],
            _MAIN: [_FRAME, _CHOICE, _CHAT],
            _CHOICE: [_CHAT_TOGGLE, _ORIGINAL_TOGGLE],
            _CHAT: [_REFRESH, _SEND],
            _FRAME: [_IFRAME],
            _IFRAME: [_NATIVE],
        }
        if flattened:
            children[_MAIN] = [_FRAME, _CHAT_TOGGLE, _ORIGINAL_TOGGLE, _CHAT]
        if approve_panels:
            children[_MAIN].extend((_LAUNCH, _GATE, _PANELS))
            children[_LAUNCH] = [_NOTICE]
            children[_NOTICE] = []
        roles = {
            _MAIN: "landmark",
            _FRAME: "section",
            _CHOICE: "section",
            _CHAT: "section",
            _CHAT_TOGGLE: "toggle button",
            _ORIGINAL_TOGGLE: "toggle button",
            _REFRESH: "push button",
            _SEND: "push button",
            _IFRAME: "internal frame",
            _NATIVE: "document web",
            _LAUNCH: "status bar",
            _NOTICE: "static",
            _GATE: "push button",
            _PANELS: "landmark",
        }
        markup = {
            _MAIN: {"tag": "main"},
            _FRAME: {"tag": "div", "id": "studio-frame"},
            _CHOICE: {"tag": "div", "id": "studio-chat-choice"},
            _CHAT: {"tag": "section", "id": "studio-chat"},
            _CHAT_TOGGLE: {"tag": "button", "id": "studio-open-chat"},
            _ORIGINAL_TOGGLE: {"tag": "button", "id": "studio-open-stock"},
            _REFRESH: {"tag": "button", "id": "studio-refresh-chat"},
            _SEND: {"tag": "button", "class": "send"},
            _IFRAME: {"tag": "iframe"},
            _LAUNCH: {"tag": "p", "id": "studio-launch"},
            _GATE: {"tag": "button", "id": "studio-approval-check"},
            _PANELS: {"tag": "nav", "id": "studio-approved-panels"},
        }
        names = {
            _CHAT: "Chat",
            _CHAT_TOGGLE: "Chat",
            _ORIGINAL_TOGGLE: "Original OpenCode",
            _REFRESH: "Refresh transcript",
            _IFRAME: "Original OpenCode",
            _GATE: "Show approved panels",
            _PANELS: "Approved workspace panels",
        }
        shown = (1 << stock_window._SHOWING) | (1 << stock_window._VISIBLE)
        enabled = (1 << stock_window._ENABLED) | (1 << stock_window._SENSITIVE)
        target = (
            _CHAT_TOGGLE
            if return_to_chat
            else (_ORIGINAL_TOGGLE if original else _REFRESH)
        )
        if approve_panels:
            target = _GATE
        states = {}

        def state(node):
            default = shown if server.acted else shown | enabled
            show_original = (original and server.acted) or (
                return_to_chat and not server.acted
            )
            if (node == _FRAME and not show_original) or (
                node == _CHAT and show_original
            ):
                default = 0
            if (node == _GATE and server.acted) or (
                node == _PANELS and not server.acted
            ):
                default = 0
            return states.get(node, default)

        def name(node):
            if node == _NOTICE:
                if server.acted and state(_PANELS):
                    return "Approved workspace reads are available."
                return (
                    "Manager document verified. Type APPROVE in the launcher terminal, "
                    "then select Show approved panels here."
                )
            return names[node]

        read = Mock()
        read.bus_id.return_value = _BUS_ID
        read.children.side_effect = children.__getitem__
        read.role.side_effect = roles.__getitem__
        read.markup.side_effect = markup.__getitem__
        read.name.side_effect = name
        read.state.side_effect = state
        read.at_point.return_value = target
        read.document_url.return_value = stock_window._original_session_url(
            _MANAGER_URL, _ORIGIN, _ROOT
        )
        read._query.side_effect = lambda *args: b"0 0 100 100"

        @contextmanager
        def pinned(_binding, *, deadline):
            self.assertIs(_binding, binding)
            self.assertGreater(deadline, monotonic())
            yield read

        with TemporaryDirectory() as work, ExitStack() as stack:
            auth = Path(work).resolve() / ".Xauthority"
            auth.write_bytes(_auth())
            auth.chmod(0o600)
            env = {"DISPLAY": ":0", "XAUTHORITY": str(auth), "XDG_SESSION_TYPE": "x11"}
            for obj, name, args in (
                (
                    stock_browser.StockBrowser,
                    "check_current",
                    {"return_value": _TARGET.pid},
                ),
                (stock_window._WindowBinding, "recheck", {}),
                (stock_window._WindowBinding, "_pinned_read", {"new": pinned}),
                (stock_browser, "_environment", {"return_value": env}),
                (x11, "_login_session", {"return_value": "seat"}),
                (x11, "_connect", {"side_effect": server.open}),
                (x11, "_peer", {"return_value": server.peer}),
                (x11, "_Server", {"return_value": Mock(peer=server.peer)}),
            ):
                stack.enter_context(patch.object(obj, name, **args))

            def click(**overrides):
                gesture = (
                    actor.click_original_open_code
                    if original
                    else actor.click_chat_refresh_transcript
                )
                arguments = dict(
                    tab=tab,
                    session="c12",
                    window=_TARGET.window,
                    point=(34, 56),
                    deadline=_due(),
                )
                if return_to_chat:
                    gesture = actor.click_chat_from_original
                    arguments.update(
                        native_origin=_ORIGIN, root=_ROOT, xi2_devices=(2, 4)
                    )
                if approve_panels:
                    gesture = actor.click_show_approved_panels
                    arguments["xi2_devices"] = (2, 4)
                return gesture(browser, **(arguments | overrides))

            yield SimpleNamespace(
                server=server,
                raw=raw,
                target=target,
                read=read,
                click=click,
                children=children,
                markup=markup,
                roles=roles,
                states=states,
                shown=shown,
                enabled=enabled,
                browser=browser,
                tab=tab,
            )

    def test_scoped_delivery_and_no_view_assertion_for_either_control(self):
        for original, flattened in ((False, False), (True, False), (True, True)):
            with (
                self.subTest(original=original, flattened=flattened),
                self.fixture(original=original, flattened=flattened) as ax,
            ):
                self.assertIsNone(ax.click())
                self.assertEqual(ax.server.writes, [_PRESS_RELEASE])
                self.assertTrue(ax.raw.closed)
                self.assertTrue(ax.server.control.closed)
                self.assertTrue(ax.server.data.closed)
                self.assertFalse(ax.server.enabled)
                self.assertEqual(
                    ax.read.at_point.call_args_list, [call(_DOC, (34, 56))] * 3
                )
                self.assertNotIn(call(_SEND), ax.read.name.call_args_list)

    def test_xi2_view_actions_do_not_fall_back_to_core_delivery(self):
        routed = actor.xorg_click_trace.RoutedClick(_TARGET, (10, 20), 2, 4, 25, 26)

        @contextmanager
        def witness(*_args, **kwargs):
            self.assertEqual(
                kwargs["arm_probe"].keywords,
                {"action_role": "open-original" if original else "refresh-chat"},
            )
            yield SimpleNamespace(dispatch_window=nullcontext, receipt=routed)

        for original in (False, True):
            with (
                self.subTest(original=original),
                self.fixture(original=original, core_delivery=False) as ax,
                patch.object(x11, "collect_click") as core,
                patch.object(
                    actor.xorg_click_trace, "collect_output_click", side_effect=witness
                ),
            ):
                self.assertIs(ax.click(xi2_devices=(2, 4)), routed)
                self.assertEqual(ax.server.writes, [_PRESS_RELEASE])
                self.assertTrue(ax.raw.closed)
                core.assert_not_called()

    def test_show_approved_panels_accepts_only_the_documented_async_transition(self):
        routed = actor.xorg_click_trace.RoutedClick(_TARGET, (10, 20), 2, 4, 25, 26)

        @contextmanager
        def witness(*_args, **kwargs):
            self.assertEqual(
                kwargs["arm_probe"].keywords, {"action_role": "show-panels"}
            )
            yield SimpleNamespace(dispatch_window=nullcontext, receipt=routed)

        for outcome in (
            "settled",
            "pending",
            "unknown-target",
            "unexpected-disappearance",
        ):
            with (
                self.subTest(outcome=outcome),
                self.fixture(approve_panels=True, core_delivery=False) as ax,
                patch.object(x11, "collect_click") as core,
                patch.object(
                    actor.xorg_click_trace, "collect_output_click", side_effect=witness
                ),
            ):
                if outcome == "pending":
                    ax.states[_GATE] = ax.shown | ax.enabled
                    ax.states[_PANELS] = 0
                elif outcome == "unknown-target":
                    ax.read.at_point.return_value = _REFRESH
                elif outcome == "unexpected-disappearance":
                    ax.states[_PANELS] = 0
                if outcome in ("settled", "pending"):
                    self.assertIs(ax.click(), routed)
                else:
                    error = (
                        delivery.DeliveryUnverified
                        if outcome == "unknown-target"
                        else actor.ClickUnconfirmed
                    )
                    with self.assertRaises(error):
                        ax.click()
                self.assertEqual(
                    ax.server.writes,
                    [] if outcome == "unknown-target" else [_PRESS_RELEASE],
                )
                core.assert_not_called()

    def test_return_from_exact_original_session_to_chat(self):
        routed = actor.xorg_click_trace.RoutedClick(_TARGET, (10, 20), 2, 4, 25, 26)

        @contextmanager
        def witness(*_args, **kwargs):
            self.assertEqual(
                kwargs["arm_probe"].keywords, {"action_role": "return-chat"}
            )
            yield SimpleNamespace(dispatch_window=nullcontext, receipt=routed)

        for outcome in (
            "success",
            "different root",
            "ambiguous view",
            "unavailable trace",
        ):
            with (
                self.subTest(outcome=outcome),
                self.fixture(return_to_chat=True, core_delivery=False) as ax,
                patch.object(x11, "collect_click") as core,
                patch.object(
                    actor.xorg_click_trace, "collect_output_click", side_effect=witness
                ) as probe,
            ):
                if outcome == "success":
                    self.assertIs(ax.click(), routed)
                    self.assertEqual(ax.server.writes, [_PRESS_RELEASE])
                else:
                    overrides = {}
                    if outcome == "different root":
                        overrides["root"] = "sesOther"
                    elif outcome == "ambiguous view":
                        ax.states[_CHAT] = ax.shown
                    else:
                        probe.side_effect = delivery.DeliveryUnverified(
                            "synthetic refusal"
                        )
                    with self.assertRaises(
                        (delivery.DeliveryUnverified, stock_window.WindowUnverified)
                    ):
                        ax.click(**overrides)
                    self.assertFalse(ax.server.writes)
                core.assert_not_called()
                self.assertTrue(ax.raw.closed)

    def test_archive_proposals_use_their_exact_stock_roles_and_same_card(self):
        routed = actor.xorg_click_trace.RoutedClick(_TARGET, (10, 20), 2, 4, 25, 26)

        @contextmanager
        def witness(*_args, **kwargs):
            self.assertEqual(kwargs["arm_probe"].keywords, {"action_role": role})
            yield SimpleNamespace(dispatch_window=nullcontext, receipt=routed)

        path = (_DOC, _ref("archive_card"), _ref("archive_request"))
        for control, route in (
            (actor._ViewButton.WORKSPACE_BACKUP, actor.route_workspace_backup),
            (actor._ViewButton.WORKSPACE_RESTORE, actor.route_workspace_restore),
            (
                actor._ViewButton.SESSION_BACKUP_SELECT,
                actor.route_session_backup_select,
            ),
            (
                actor._ViewButton.SESSION_BACKUP_REQUEST,
                actor.route_session_backup_request,
            ),
        ):
            role = actor._VIEW_ROLES[control]
            hit = Mock(return_value=path)
            with (
                self.subTest(role=role),
                self.fixture(core_delivery=False) as ax,
                patch.dict(actor._ARCHIVE_HITS, {control: hit}),
                patch.object(
                    actor.xorg_click_trace, "collect_output_click", side_effect=witness
                ),
                patch.object(x11, "collect_click") as core,
            ):
                self.assertIs(
                    route(
                        ax.browser,
                        ax.tab,
                        session="c12",
                        window=_TARGET.window,
                        point=(34, 56),
                        deadline=_due(),
                        xi2_devices=(2, 4),
                    ),
                    routed,
                )
                self.assertEqual(ax.server.writes, [_PRESS_RELEASE])
                self.assertEqual(
                    [
                        (row.kwargs["enabled"], row.kwargs["previous"])
                        for row in hit.call_args_list
                    ],
                    [(True, None), (True, path), (True, path), (False, path)],
                )
                core.assert_not_called()

    def test_check_turn_stays_bound_to_original_view_before_and_after_click(self):
        button = _ref("check_original_turn")
        valid = stock_window._original_session_url(_MANAGER_URL, _ORIGIN, _ROOT)
        for phase in (True, False):
            with self.subTest(enabled=phase), self.fixture(return_to_chat=True) as ax:
                ax.children[_CHOICE].append(button)
                ax.roles[button] = "push button"
                ax.markup[button] = {"tag": "button", "id": "studio-check-turn"}
                ax.states[button] = ax.shown | (ax.enabled if phase else 0)
                name = ax.read.name.side_effect
                ax.read.name.side_effect = lambda node: (
                    "Check turn" if node == button else name(node)
                )
                ax.read.at_point.return_value = button
                self.assertEqual(
                    actor._view_hit(
                        ax.tab._manager,
                        actor._ViewButton.CHECK_ORIGINAL,
                        _TARGET,
                        _due(),
                        enabled=phase,
                        original_url=valid,
                    )[-1],
                    button,
                )
                with self.assertRaises(stock_window.WindowUnverified):
                    actor._view_hit(
                        ax.tab._manager,
                        actor._ViewButton.CHECK_ORIGINAL,
                        _TARGET,
                        _due(),
                        enabled=phase,
                        original_url=valid.replace(_ROOT, "sesOther"),
                    )
                self.assertFalse(ax.server.writes)

    def test_panel_choice_is_the_exact_unique_button_in_the_approved_navigation(self):
        panel = actor.manager_panel_navigation.Panel.BACKUPS
        routed = actor.xorg_click_trace.RoutedClick(_TARGET, (10, 20), 2, 4, 25, 26)
        button, duplicate = _ref("backup_panel"), _ref("duplicate_backup_panel")

        @contextmanager
        def witness(*_args, **kwargs):
            self.assertEqual(
                kwargs["arm_probe"].keywords, {"action_role": "open-backups"}
            )
            yield SimpleNamespace(dispatch_window=nullcontext, receipt=routed)

        for multiple in (False, True):
            with (
                self.subTest(multiple=multiple),
                self.fixture(approve_panels=True, core_delivery=False) as ax,
                patch.object(
                    actor.xorg_click_trace, "collect_output_click", side_effect=witness
                ),
            ):
                ax.states[_PANELS] = ax.shown
                ax.children[_PANELS] = [button, duplicate] if multiple else [button]
                for node in ax.children[_PANELS]:
                    ax.roles[node] = "push button"
                    ax.markup[node] = {"tag": "button"}
                    ax.states[node] = ax.shown | ax.enabled
                original_name = ax.read.name.side_effect
                ax.read.name.side_effect = lambda node: (
                    "Backup/Restore"
                    if node in ax.children[_PANELS]
                    else original_name(node)
                )
                ax.read.at_point.return_value = button

                def choose():
                    return actor.route_workspace_panel(
                        ax.browser,
                        ax.tab,
                        panel=panel,
                        session="c12",
                        window=_TARGET.window,
                        point=(34, 56),
                        deadline=_due(),
                        xi2_devices=(2, 4),
                    )

                if multiple:
                    with self.assertRaises(delivery.DeliveryUnverified):
                        choose()
                    self.assertFalse(ax.server.writes)
                else:
                    self.assertIs(choose(), routed)
                    self.assertEqual(ax.server.writes, [_PRESS_RELEASE])

    def test_source_scope_hit_and_admission_are_required_before_send(self):
        for case in (
            "label only",
            "wrong role",
            "hidden choice",
            "stale tab",
            "wrong hit",
            "disabled",
            "foreign child",
            "repeated child",
            "wrong point",
            "hidden chat",
        ):
            with (
                self.subTest(case=case),
                self.fixture(original=case != "hidden chat") as ax,
            ):
                arguments = {}
                if case == "label only":
                    ax.markup[ax.target] = {"tag": "button"}
                elif case == "wrong role":
                    ax.roles[ax.target] = "push button"
                elif case == "hidden choice":
                    ax.states[_CHOICE] = 0
                elif case == "stale tab":
                    ax.tab._child = None
                elif case == "wrong hit":
                    ax.read.at_point.return_value = _SEND
                elif case == "disabled":
                    ax.states[ax.target] = ax.shown
                elif case == "foreign child":
                    ax.children[_CHOICE].append((":1.9", ax.target[1]))
                elif case == "repeated child":
                    ax.children[_CHOICE].append(ax.target)
                elif case == "hidden chat":
                    ax.states[_CHAT] = 0
                else:
                    arguments["point"] = (True, 56)
                with self.assertRaises(delivery.DeliveryUnverified):
                    ax.click(**arguments)
                self.assertFalse(ax.server.writes)

    def test_collector_refusal_before_click_and_uncertainty_after_click(self):
        with self.fixture() as ax:
            ax.read.at_point.side_effect = (ax.target, _SEND)
            with self.assertRaisesRegex(
                delivery.DeliveryUnverified, "view-hit-unverified"
            ):
                ax.click()
            self.assertFalse(ax.server.writes)
            self.assertTrue(ax.server.data.closed)

        with self.fixture(fault="early pair") as ax:
            with self.assertRaises(delivery.DeliveryUnverified):
                ax.click()
            self.assertFalse(ax.server.writes)

        for fault in ("no core pair", "xi2", "trailing end"):
            with self.subTest(fault=fault), self.fixture(fault=fault) as ax:
                with self.assertRaises(actor.ClickUnconfirmed):
                    ax.click()
                self.assertEqual(ax.server.writes, [_PRESS_RELEASE])
                self.assertTrue(ax.raw.closed)
                self.assertTrue(ax.server.control.closed)
                self.assertTrue(ax.server.data.closed)

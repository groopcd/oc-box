"""Compose scoped Sends with inert graphical endpoints and real Send sockets."""

from contextlib import ExitStack, contextmanager
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from threading import current_thread
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools import exercise_studio_installed_podman as exercise
from tools.studio_installed_fixture import foreground_controls as controls
from tools.studio_installed_fixture import x11_input as actor


send = controls.send
stock = actor.stock_window
_CASE_PLAN = b"synthetic"
_URL = f"http://manager.{'a' * 32}.localhost:8080/studio"
_NATIVE_ORIGIN = f"http://native.{'a' * 32}.localhost:8081"
_ROOT = "sesSynthetic"
_DOC = (":1.2", "/org/a11y/atspi/accessible/document")
_SEND = (":1.2", "/org/a11y/atspi/accessible/send")
_ORIGINAL_SEND = (":1.2", "/org/a11y/atspi/accessible/original_send")
_ORIGINAL_PATH = ((_DOC,), (_DOC, _ORIGINAL_SEND), ())
_CONTROL = stock.SendControl(Path("/synthetic/accessibility"), "a" * 32, _DOC, _SEND)
_TARGET = actor.delivery.Target(1024, 0x400000, 0x400002, 0x242, 14, 22)
_PEER = """
import socket
import sys
from tools.studio_installed_fixture import send_coordination as send

deadline = float(sys.argv[1])

def serve(fd, role, outcome):
    child = send.ChildSendAttempt(int(fd), role)
    wire = child._wire

    def expect(operation):
        wire.expect(operation, child._parent, deadline, lambda: send._remaining(deadline))

    with wire.sock:
        if outcome == "unused":
            expect(b"")
        else:
            wire.send(send._READY)
            expect(send._START)
            wire.send(send._ACK if outcome != "bad-ack" else send._READY)
            if outcome in ("bad-ack", "cancelled", "wrong-target"):
                expect(send._CANCEL)
            else:
                expect(send._FINISH)
                expect(b"")
                wire.send(send._RETIRED)
                if outcome == "bad-retirement":
                    wire.send(send._RETIRED)
                wire.sock.shutdown(socket.SHUT_WR)

for fd, role, outcome in zip(*[iter(sys.argv[2:])] * 3, strict=True):
    serve(fd, role, outcome)
# Keep the exact foreground live until the test releases it separately.
sys.stdin.buffer.read(1)
"""


@unittest.skipUnless(
    sys.platform == "linux" and hasattr(os, "pidfd_open") and hasattr(os, "P_PIDFD"),
    "Linux credentialed sockets and pidfd waits required",
)
class InstalledChatSendTests(unittest.TestCase):
    @contextmanager
    def case(
        self, *, browser_name="brave", role="primary", outcome="clean", original=False
    ):
        case = object.__new__(exercise.InstalledSendCase)
        handoff = SimpleNamespace(parent=os.getppid())
        loader = object.__new__(exercise._FixtureImports)
        loader.load = lambda name: {exercise._X11_INPUT: actor}[name]
        case._handoff, case._loader = handoff, loader
        case._control_module = controls
        case._plan = _CASE_PLAN
        case._owner = os.getpid(), current_thread()
        case._browser, case._deadline = browser_name, monotonic() + 8
        case._phase = "primary" if role == "primary" else "delivered"
        case._manager_urls = {role: _URL}
        case._native_origins = {role: _NATIVE_ORIGIN}
        case._reviewed_panels = {role}
        case._routing = {}
        case._fixture = SimpleNamespace(ROOT=_ROOT)
        case._primary_chat_tab = None
        scope = controls.release_scope("a" * 40, "b" * 64, "c" * 32, _ROOT, "d" * 64)

        browser = object.__new__(actor.stock_browser.StockBrowser)
        browser._browser = browser_name
        browser._binding = browser._navigation_started = False
        browser._close_deadline = None
        browser._exit_started = False
        browser._process, browser._pins = object(), ((Path("/synthetic/browser"),),)
        browser.check_current = lambda: _TARGET.pid

        tab = object.__new__(stock._ExistingTab)
        tab._browser, tab._url = browser_name, _URL
        tab._armed = tab._spent = True
        tab._child = object.__new__(stock._Owned)
        tab._child.pid = _TARGET.pid
        binding = tab._manager = object.__new__(stock._WindowBinding)
        binding._child, binding._url = tab._child, _URL
        binding._anchors = stock._WindowAnchors("a" * 32, _DOC, _DOC, _DOC, _DOC, _DOC)

        @contextmanager
        def existing_tab(*_args, **_kwargs):
            yield tab

        with controls.release.WorkspaceReleaseRelay(
            scope, deadline=case._deadline
        ) as relay:
            plan = controls.ParentForegroundControls(
                role, relay, browser=browser_name, deadline=case._deadline
            )
            case._relay, case._plans = relay, {role: plan}
            deadline = monotonic() + 5
            attempt = plan.attempts[0]
            # Subscribe only the synthetic peer. The existing foreground
            # custody suite covers the earlier sealed descriptor grant.
            with ExitStack() as loans:
                fd = loans.enter_context(attempt.inherit_fd())
                args = [str(fd), role, outcome]
                fds = [fd]
                if original:
                    original_fd = loans.enter_context(plan.attempts[1].inherit_fd())
                    args.extend(
                        (str(original_fd), "primary_original_open_code", "clean")
                    )
                    fds.append(original_fd)
                process = subprocess.Popen(
                    [sys.executable, "-B", "-c", _PEER, str(deadline), *args],
                    pass_fds=tuple(fds),
                    stdin=subprocess.PIPE,
                )
            held = plan.held = send.HeldSendChild(process)
            plan._scope = scope
            plan._spent = True
            plan._case_sha256 = sha256(_CASE_PLAN).hexdigest()
            owner = object.__new__(exercise.InstalledForeground)
            owner._process, owner._controls = process, plan
            case.primary = owner if role == "primary" else None
            case.repeat = owner if role == "repeat" else None

            def acquire(*, deadline):
                self.assertEqual(attempt.readback().phase, send.SendPhase.READY)
                self.assertEqual(deadline, attempt._deadline)
                return _CONTROL

            def route(stock_browser, bound, control, **target):
                self.assertEqual(attempt.readback().phase, send.SendPhase.ACKNOWLEDGED)
                self.assertIs(attempt._child, plan.held)
                self.assertEqual(
                    (stock_browser, bound, control), (browser, binding, _CONTROL)
                )
                self.assertEqual(
                    target,
                    {
                        "session": "c12",
                        "window": _TARGET.window,
                        "point": (14, 22),
                        "devices": (2, 4),
                        "action_role": role,
                        "deadline": deadline,
                    },
                )
                if outcome == "cancelled":
                    raise actor.ClickUnconfirmed("x11-xtest-click-unconfirmed")
                hit = (
                    replace(_TARGET, window=_TARGET.window + 1)
                    if outcome == "wrong-target"
                    else _TARGET
                )
                return actor.xorg_click_trace.RoutedClick(hit, (9, 11), 2, 4, 25, 26)

            def action(*, on_original=False, **changes):
                plan = {
                    "foreground": owner,
                    "browser": browser,
                    "tab": tab,
                    "manager_url": _URL,
                    "session": "c12",
                    "window": _TARGET.window,
                    "point": (14, 22),
                    "devices": (2, 4),
                    "deadline": deadline,
                }
                with (
                    patch.object(exercise, "_admitted_handoff", handoff),
                    patch.object(exercise.sys, "meta_path", [loader]),
                ):
                    route = (
                        case.route_original_send
                        if on_original
                        else case.route_chat_send
                    )
                    return route(**(plan | changes))

            try:
                with (
                    patch.object(stock, "bind_existing_tab", existing_tab),
                    patch.object(
                        binding, "acquire_send_control", side_effect=acquire
                    ) as read,
                    patch.object(actor, "route_chat_send", side_effect=route) as click,
                    browser.bind_existing_tab(
                        expected_url=_URL, deadline=deadline
                    ) as bound,
                ):
                    self.assertIs(bound, tab)
                    yield case, attempt, held, action, read, click
            finally:
                plan.close()
                process.stdin.close()
                try:
                    self.assertEqual(held.reap(deadline=monotonic() + 5), 0)
                finally:
                    if process.returncode is None:
                        process.kill()
                        process.wait(timeout=3)

    def test_current_chat_slot_routes_only_after_ack_and_retires_with_live_owner(self):
        bindings = set()
        for browser, role in (
            ("brave", "primary"),
            ("firefox", "primary"),
            ("brave", "repeat"),
        ):
            with (
                self.subTest(browser=browser, role=role),
                self.case(browser_name=browser, role=role) as (
                    case,
                    attempt,
                    held,
                    action,
                    read,
                    click,
                ),
            ):
                observed = action()
                self.assertEqual(observed.role, role)
                self.assertRegex(observed.owner_tab_sha256, r"^[0-9a-f]{64}$")
                self.assertRegex(observed.target_sha256, r"^[0-9a-f]{64}$")
                bindings.add(observed.owner_tab_sha256)
                self.assertEqual(
                    attempt.readback(),
                    send.SendChannelReadback(send.SendPhase.RETIRED, False),
                )
                self.assertIsNone(held.exit_code)
                if role == "primary":
                    original = case._plans["primary"].attempts[1]
                    self.assertEqual(
                        original.readback(),
                        send.SendChannelReadback(send.SendPhase.NEW, False),
                    )
                with self.assertRaises(ValueError):
                    action()
                read.assert_called_once()
                click.assert_called_once()
        self.assertEqual(len(bindings), 3)

    def test_original_routes_only_after_chat_on_the_same_bound_primary_tab(self):
        with self.case(original=True) as (case, _, held, action, _, click):
            original = case._plans["primary"].attempts[1]
            unchanged = send.SendChannelReadback(send.SendPhase.NEW, False)

            def qualify(_tab, *, native_origin, root, point, deadline):
                self.assertEqual(original.readback().phase, send.SendPhase.READY)
                self.assertEqual(
                    (native_origin, root, point), (_NATIVE_ORIGIN, _ROOT, (14, 22))
                )
                self.assertEqual(deadline, original._deadline)
                return _ORIGINAL_PATH

            def route(browser, control, **placement):
                self.assertEqual(original.readback().phase, send.SendPhase.ACKNOWLEDGED)
                self.assertIs(original._child, held)
                self.assertIs(control.tab, browser._binding)
                self.assertEqual(control.path, _ORIGINAL_PATH)
                self.assertEqual(placement["deadline"], original._deadline)
                return actor.xorg_click_trace.RoutedClick(
                    _TARGET, (9, 11), 2, 4, 25, 26
                )

            with (
                patch.object(
                    stock._ExistingTab,
                    "qualify_original_send",
                    autospec=True,
                    side_effect=qualify,
                ) as read,
                patch.object(
                    actor, "route_original_send", side_effect=route
                ) as original_click,
            ):
                with self.assertRaises(ValueError):
                    action(on_original=True)
                self.assertEqual(original.readback(), unchanged)
                chat = action()
                case._primary_chat_tab = "0" * 64
                with self.assertRaises(ValueError):
                    action(on_original=True)
                self.assertEqual(original.readback(), unchanged)
                read.assert_not_called()
                original_click.assert_not_called()
                case._primary_chat_tab = chat.owner_tab_sha256

                observed = action(on_original=True)
                self.assertEqual(observed.role, "primary_original_open_code")
                self.assertEqual(observed.owner_tab_sha256, chat.owner_tab_sha256)
                self.assertNotEqual(observed.target_sha256, chat.target_sha256)
                self.assertEqual(
                    original.readback(),
                    send.SendChannelReadback(send.SendPhase.RETIRED, False),
                )
                with self.assertRaises(ValueError):
                    action(on_original=True)
                click.assert_called_once()
                read.assert_called_once()
                original_click.assert_called_once()

    def test_foreign_unready_or_unbounded_slot_refuses_before_arming(self):
        with self.case(outcome="unused") as (case, attempt, _, action, read, click):
            for changes in (
                {"foreground": object.__new__(exercise.InstalledForeground)},
                {"tab": object.__new__(stock._ExistingTab)},
                {"manager_url": _URL + "#unspent"},
                {"deadline": case._deadline + 1},
                {"deadline": monotonic() - 1},
                {"devices": None},
            ):
                with (
                    self.subTest(changes=changes),
                    self.assertRaises((ValueError, send.SendCoordinationRefused)),
                ):
                    action(**changes)
            case._phase = "repeat"  # Prior history delivery has not completed.
            with self.assertRaises(ValueError):
                action()
            self.assertEqual(
                attempt.readback(), send.SendChannelReadback(send.SendPhase.NEW, False)
            )
            read.assert_not_called()
            click.assert_not_called()

    def test_uncertain_routing_or_unretired_native_window_cannot_return_or_retry(self):
        for outcome, phase, error, count in (
            ("bad-ack", send.SendPhase.START_SENT, send.SendCoordinationRefused, 0),
            ("cancelled", send.SendPhase.ACKNOWLEDGED, actor.ClickUnconfirmed, 1),
            ("wrong-target", send.SendPhase.ACKNOWLEDGED, actor.ClickUnconfirmed, 1),
            (
                "bad-retirement",
                send.SendPhase.FINISH_SENT,
                send.SendCoordinationRefused,
                1,
            ),
        ):
            with (
                self.subTest(outcome=outcome),
                self.case(outcome=outcome) as (_, attempt, _, action, read, click),
            ):
                with self.assertRaises(error):
                    action()
                self.assertEqual(
                    attempt.readback(), send.SendChannelReadback(phase, True)
                )
                with self.assertRaises(ValueError):
                    action()
                read.assert_called_once()
                self.assertEqual(click.call_count, count)

    def test_each_send_needs_both_views_even_with_finalized_native_evidence(self):
        case = object.__new__(exercise.InstalledSendCase)
        case._owner = os.getpid(), current_thread()
        case._browser, case._phase = "firefox", "spent"
        case._control_module = controls
        case._relay = SimpleNamespace(_scope=SimpleNamespace(root_sha256="c" * 64))
        case._turn_plan = lambda slot: (
            1,
            f"Synthetic {slot} prompt",
            f"Synthetic {slot} reply",
        )
        case._routing, case._views, results = {}, {}, {}
        for index, slot in enumerate(("primary", "primary_original_open_code"), 1):
            _, prompt, reply = case._turn_plan(slot)
            view = {
                "root_sha256": "c" * 64,
                "prompt_sha256": sha256(prompt.encode()).hexdigest(),
                "reply_sha256": sha256(reply.encode()).hexdigest(),
            }
            results[slot] = {
                "native": {
                    **view,
                    "user_id_sha256": str(index) * 64,
                    "assistant_id_sha256": str(index + 2) * 64,
                },
                "checks": dict.fromkeys(controls._CHECKS, True),
                "queue_id_sha256": str(index) * 64,
                "provider_requests": 1,
                "provider_receipt_sha256": str(index + 4) * 64,
            }
            case._routing[slot] = exercise.SendRouting(
                slot, "a" * 64, str(index + 6) * 64
            )
            case._views[slot] = {
                "chat": {**view, "owner_tab_sha256": "a" * 64},
                "original_open_code": {**view, "owner_tab_sha256": "a" * 64},
            }
        case._native_results = {"primary": json.dumps(results)}
        original = case._views["primary_original_open_code"]
        expected = original["original_open_code"]
        for unverified in (None, {**expected, "owner_tab_sha256": "b" * 64}):
            original["original_open_code"] = unverified
            with self.assertRaises(ValueError):
                case.send_attempts()
        original["original_open_code"] = expected
        joined = case.send_attempts()
        self.assertEqual(joined["primary"]["origin_view"], "chat")
        self.assertEqual(
            joined["primary_original_open_code"]["origin_view"], "original_open_code"
        )
        self.assertEqual(joined["primary_original_open_code"]["views"], original)
        self.assertTrue(
            joined["primary"]["checks"]["pre_send_inbox_claim_and_history_unchanged"]
        )
        self.assertIsNot(
            joined["primary_original_open_code"]["views"]["chat"], original["chat"]
        )

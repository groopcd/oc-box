"""Inert X11 protocol fixtures; no desktop connection, input, or tracing."""

from contextlib import contextmanager, ExitStack
from enum import Enum
import socket
from struct import pack, pack_into
import sys
from threading import Thread
from time import monotonic, monotonic_ns
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from test_studio_x11_collect import _COOKIE, _setup
from tools.studio_installed_fixture import (
    stock_browser,
    stock_window,
    x11_collect as collect,
    xorg_click_scope as placement,
    xorg_click_supervisor as supervisor,
    xorg_click_trace as trace,
)
from tools.studio_installed_fixture.x11_delivery import DeliveryUnverified, Target


_ROOT, _FRAME, _WINDOW, _BASE = 0x1001, 0x800040, 0x4000AB, 0x400000
_MASK, _ACTOR_PID, _BROWSER_PID, _XORG_PID = 0x1FFFFF, 100, 412, 169
_XRES, _XI, _XTEST = 138, 133, 145
_MASTER, _KEYBOARD, _SOURCE = 13, 14, 20  # Deliberately not stock default numbers.
_POINT, _LOCAL, _DOCUMENT = (126, 89), (26, 39), (114, 72, 700, 400)
_ENV = {
    "XDG_SESSION_TYPE": "x11",
    "DISPLAY": ":4",
    "XAUTHORITY": "/run/user/1000/gdm/Xauthority",
}
_HIT = (("fixture", "/one"), ("fixture", "/two"))


def _reply(data=b"", *, detail=0, extra=b""):
    return pack("<BBHI", 1, detail, 0, len(extra) // 4) + data.ljust(24, b"\0") + extra


def _extension(name, opcode):
    request = pack("<BBHH2x", 98, 0, 2 + (len(name) + 3) // 4, len(name))
    return request + name.ljust((len(name) + 3) & ~3, b"\0"), _reply(bytes((1, opcode)))


def _pointer(child, *, mask=0, point=_POINT):
    return _reply(pack("<IIhhhhH", _ROOT, child, *point, 0, 0, mask), detail=1)


def _device(ident, role, attached, name, *, keys=0):
    header = pack("<HHHHHBx", ident, role, attached, 1, len(name), 1)
    payload = pack("<HHHH", 0, 2 + keys, ident, keys) + bytes(keys * 4)
    return header + name.ljust((len(name) + 3) & ~3, b"\0") + payload


def _script(
    *,
    focus=_WINDOW,
    core_mask=0,
    browser_pid=_BROWSER_PID,
    mask=_MASK,
    attached=_MASTER,
    extra_master=False,
    xi_buttons=0,
    fractional=0,
    origin_x=100,
    translated_x=26,
    width=900,
    extra_keyboards=0,
):
    attrs = bytearray(24)
    pack_into("<H", attrs, 4, 1)
    attrs[18] = 2
    devices = (
        _device(_KEYBOARD, 2, _MASTER, b"Virtual core keyboard")
        + _device(_SOURCE, 3, attached, b"Virtual core XTEST pointer")
        + _device(_MASTER, 1, _KEYBOARD, b"Virtual core pointer")
    )
    if extra_master:
        devices += _device(41, 1, 42, b"other master")
    for index in range(extra_keyboards):
        devices += _device(30 + index, 4, _KEYBOARD, b"fixture keyboard", keys=248)
    tree = [
        (pack("<BBHI", 38, 0, 2, node), _pointer(child, mask=core_mask))
        for node, child in ((_ROOT, _FRAME), (_FRAME, _WINDOW), (_WINDOW, 0))
    ]
    recipient = [
        (
            pack("<BBH", _XRES, 1, 1),
            _reply(pack("<I", 1), extra=pack("<II", _BASE, mask)),
        ),
        (
            pack("<BBHIII", _XRES, 4, 4, 1, _BASE, 2),
            _reply(pack("<I", 1), extra=pack("<IIII", _BASE, 2, 4, browser_pid)),
        ),
    ]
    return [
        _extension(b"X-Resource", _XRES),
        _extension(b"XInputExtension", _XI),
        _extension(b"XTEST", _XTEST),
        (pack("<BBHBB2x", _XRES, 0, 2, 1, 2), _reply(pack("<HH", 1, 2))),
        (pack("<BBHHH", _XI, 47, 2, 2, 0), _reply(pack("<HH", 2, 0), detail=47)),
        (pack("<BBHBxH", _XTEST, 0, 2, 2, 2), _reply(pack("<H", 2), detail=2)),
        (collect._FOCUS, _reply(pack("<I", focus))),
        *tree,
        *recipient,
        (
            pack("<BBHI", 14, 0, 2, _WINDOW),
            _reply(pack("<IhhHH", _ROOT, 0, 0, width, 500), detail=24),
        ),
        (
            pack("<BBHIIhh", 40, 0, 4, _WINDOW, _ROOT, 0, 0),
            _reply(pack("<Ihh", 0, origin_x, 50), detail=1),
        ),
        (
            pack("<BBHH2x", _XI, 48, 2, 0),
            _reply(
                pack("<H", 3 + extra_master + extra_keyboards), detail=48, extra=devices
            ),
        ),
        (b"\x75\x00\x01\x00", _reply(detail=3, extra=b"\x01\x02\x03\x00")),
        *recipient,
        (collect._FOCUS, _reply(pack("<I", focus))),
        *tree,
        (pack("<BBHI", 3, 0, 2, _WINDOW), _reply(attrs, extra=bytes(12))),
        (
            pack("<BBHIIhh", 40, 0, 4, _ROOT, _WINDOW, *_POINT),
            _reply(pack("<Ihh", 0, translated_x, _LOCAL[1]), detail=1),
        ),
        (
            pack("<BBHIH2x", _XI, 40, 3, _WINDOW, _MASTER),
            _reply(
                pack(
                    "<IIiiii",
                    _ROOT,
                    0,
                    (_POINT[0] << 16) + fractional,
                    _POINT[1] << 16,
                    translated_x << 16,
                    _LOCAL[1] << 16,
                ),
                detail=40,
                extra=pack("<BxH20xII", 1, 2, 0, xi_buttons),
            ),
        ),
    ]


class ProbeTests(unittest.TestCase):
    @contextmanager
    def _inert(self, script):
        # The peer sends actual X11 wire replies only after the exact request.
        # Any unexpected request, including an input write, fails the fixture.
        client, peer = socket.socketpair()
        failures, seen = [], []

        def serve():
            try:
                with peer:
                    peer.settimeout(2)
                    auth = (
                        pack("<BBHHHHH", 0x6C, 0, 11, 0, 18, len(_COOKIE), 0)
                        + b"MIT-MAGIC-COOKIE-1\0\0"
                        + _COOKIE
                    )
                    self.assertEqual(peer.recv(len(auth), socket.MSG_WAITALL), auth)
                    peer.sendall(_setup(0x200000, root=_ROOT))
                    for sequence, (request, reply) in enumerate(script, 1):
                        data = peer.recv(len(request), socket.MSG_WAITALL)
                        if not data:
                            return
                        seen.append(data)
                        self.assertEqual(data, request)
                        peer.sendall(reply[:2] + pack("<H", sequence) + reply[4:])
                    self.assertEqual(peer.recv(1), b"")
            except Exception as error:
                failures.append(error)

        thread = Thread(target=serve)
        thread.start()
        try:
            with client:
                yield client, seen
        finally:
            thread.join(timeout=3)
            self.assertFalse(thread.is_alive())
            if failures:
                raise failures[0]

    def _stocks(self):
        child = object.__new__(stock_window._Owned)
        child.pid, child.pidfd = _BROWSER_PID, 71
        binding = object.__new__(stock_window._WindowBinding)
        binding._child = child
        tab = object.__new__(stock_window._ExistingTab)
        tab._child, tab._manager, tab._browser = child, binding, "brave"
        tab._armed = tab._spent = True
        browser = object.__new__(stock_browser.StockBrowser)
        browser._home, browser._desktop = supervisor._HOME / "studio-brave", {}
        browser._browser, browser._binding, browser._navigation_started = (
            "brave",
            tab,
            True,
        )
        browser.check_current = lambda: _BROWSER_PID
        return browser, tab

    @contextmanager
    def _source(self, raw, expected_hit=_HIT):
        browser, tab = self._stocks()
        server = SimpleNamespace(
            exe=70, pidfd=72, peer=(_XORG_PID, 1000, 1000), current=Mock()
        )
        with ExitStack() as files:
            for key in ("getuid", "geteuid", "getgid", "getegid"):
                files.enter_context(patch.object(placement.os, key, return_value=1000))
            for owner, name, answer in (
                (placement, "_account", (1000, 1000)),
                (stock_browser, "_environment", _ENV),
                (collect, "_login_session", ("session", b"u 2", "bus")),
                (collect, "_connect", raw),
                (collect, "_Server", server),
                (collect, "_authority", (_COOKIE, "authority")),
                (collect, "_authority_current", None),
                (collect, "_browser_point", _DOCUMENT),
                (trace, "_stock_elf", None),
            ):
                files.enter_context(patch.object(owner, name, return_value=answer))
            if expected_hit is not None:
                files.enter_context(
                    patch.object(placement, "_role_hit", return_value=expected_hit)
                )
            yield browser, tab

    def test_binder_derives_window_route_and_points_and_rechecks_originals(self):
        deadline = monotonic() + 5
        script = _script(extra_keyboards=5) * 3
        with self._inert(script) as (raw, seen), self._source(raw) as (browser, tab):
            with placement.bind_click_scope(
                browser,
                tab,
                session="2",
                action_role="show-panels",
                point=_POINT,
                deadline=deadline,
            ) as bound:
                result = bound.scope
                self.assertEqual(
                    result.target, Target(_BROWSER_PID, _BASE, _WINDOW, _ROOT, *_POINT)
                )
                self.assertEqual((result.display, result.server_pid), (":4", _XORG_PID))
                self.assertEqual(
                    (result.resource_mask, result.event_point, result.xi_opcode),
                    (_MASK, _LOCAL, _XI),
                )
                self.assertEqual(result.devices, (_MASTER, _SOURCE))
                self.assertEqual((bound.xorg_pidfd, bound.browser_pidfd), (72, 71))
                self.assertIs(bound.recheck(deadline=deadline), result)
                self.assertIs(bound._claim_actor(), result)
                with self.assertRaises(DeliveryUnverified):
                    bound._claim_actor()
            with self.assertRaises(DeliveryUnverified):
                _ = bound.scope
        self.assertEqual(seen, [request for request, _ in script])

    def test_refuses_changed_peer_focus_mapping_point_and_nonidle_route(self):
        for changes in (
            {"focus": _FRAME},
            {"core_mask": 1 << 8},
            {"browser_pid": _ACTOR_PID},
            {"mask": _MASK >> 1},
            {"attached": 37},
            {"extra_master": True},
            {"xi_buttons": 1 << 18},
            {"fractional": 1},
            {"translated_x": 27},
        ):
            with (
                self.subTest(changes=changes),
                self._inert(_script(**changes)) as (raw, _),
            ):
                with (
                    self._source(raw) as (browser, tab),
                    self.assertRaises(DeliveryUnverified),
                ):
                    with placement.bind_click_scope(
                        browser,
                        tab,
                        session="2",
                        action_role="open-original",
                        point=_POINT,
                        deadline=monotonic() + 5,
                    ):
                        self.fail("unverified scope returned")

    def test_workspace_backup_rechecks_only_the_archive_request_hit(self):
        deadline = monotonic() + 5
        helper = SimpleNamespace(hit=Mock(return_value=_HIT))
        package = sys.modules[placement.__package__]
        with (
            self._inert(_script() * 3) as (raw, _),
            self._source(raw, expected_hit=None) as (browser, tab),
            patch.object(package, "archive_workspace_button", helper, create=True),
            placement.bind_click_scope(
                browser,
                tab,
                session="2",
                action_role="workspace-backup",
                point=_POINT,
                deadline=deadline,
            ) as bound,
        ):
            self.assertEqual(bound.scope.role, "workspace-backup")
            self.assertIs(bound.recheck(deadline=deadline), bound.scope)
            self.assertEqual(helper.hit.call_count, 3)
            for seen in helper.hit.call_args_list:
                self.assertEqual(
                    seen.args, (tab._manager, bound.scope.target, deadline)
                )
                self.assertEqual(seen.kwargs, {"enabled": True, "previous": None})

    def test_workspace_restore_rechecks_only_the_restore_request_hit(self):
        deadline = monotonic() + 5
        changed_path = (*_HIT[:-1], ("fixture", "/replacement"))
        helper = SimpleNamespace(
            hit=Mock(side_effect=AssertionError),
            hit_restore=Mock(side_effect=[_HIT, _HIT, changed_path]),
        )
        package = sys.modules[placement.__package__]
        with (
            self._inert(_script() * 3) as (raw, _),
            self._source(raw, expected_hit=None) as (browser, tab),
            patch.object(package, "archive_workspace_button", helper, create=True),
            placement.bind_click_scope(
                browser,
                tab,
                session="2",
                action_role="workspace-restore",
                point=_POINT,
                deadline=deadline,
            ) as bound,
        ):
            scope = bound.scope
            self.assertEqual(scope.role, "workspace-restore")
            with self.assertRaisesRegex(DeliveryUnverified, "placement-unverified"):
                bound.recheck(deadline=deadline)
            self.assertEqual(helper.hit_restore.call_count, 3)
            for seen in helper.hit_restore.call_args_list:
                self.assertEqual(seen.args, (tab._manager, scope.target, deadline))
                self.assertEqual(seen.kwargs, {"enabled": True, "previous": None})
            helper.hit.assert_not_called()

    def test_session_backup_uses_the_matching_helper_on_every_placement_sample(self):
        package = sys.modules[placement.__package__]
        changed_path = (*_HIT[:-1], ("fixture", "/different-session-control"))
        for role, name in (
            ("session-backup-select", "hit_select"),
            ("session-backup-request", "hit_request"),
        ):
            deadline = monotonic() + 5
            helper = SimpleNamespace(
                hit_select=Mock(side_effect=AssertionError),
                hit_request=Mock(side_effect=AssertionError),
            )
            hit = Mock(side_effect=[_HIT, _HIT, changed_path])
            setattr(helper, name, hit)
            with (
                self.subTest(role=role),
                self._inert(_script() * 3) as (raw, _),
                self._source(raw, expected_hit=None) as (browser, tab),
                patch.object(package, "archive_session_button", helper, create=True),
                placement.bind_click_scope(
                    browser,
                    tab,
                    session="2",
                    action_role=role,
                    point=_POINT,
                    deadline=deadline,
                ) as bound,
            ):
                scope = bound.scope
                self.assertEqual(scope.role, role)
                with self.assertRaisesRegex(DeliveryUnverified, "placement-unverified"):
                    bound.recheck(deadline=deadline)
                self.assertEqual(hit.call_count, 3)
                for seen in hit.call_args_list:
                    self.assertEqual(seen.args, (tab._manager, scope.target, deadline))
                    self.assertEqual(seen.kwargs, {"enabled": True, "previous": None})

    def test_only_closed_archive_actions_are_admitted(self):
        browser, tab = self._stocks()
        with patch.object(placement, "_account", side_effect=AssertionError):
            for role in (
                "session-backup",
                "session-backup-select-other",
                "session-backup-request-other",
                "refresh-sessions",
                "workspace-restore-other",
                "Restore workspace",
                "workspace-backup-other",
            ):
                with self.subTest(role=role), self.assertRaises(DeliveryUnverified):
                    with placement.bind_click_scope(
                        browser,
                        tab,
                        session="2",
                        action_role=role,
                        point=_POINT,
                        deadline=monotonic() + 5,
                    ):
                        self.fail("unreviewed archive action accepted")

    def test_each_panel_binding_rechecks_its_exact_panel(self):
        panels = Enum(
            "Panel",
            {
                "STATUS": ("open-status", "Status"),
                "SESSIONS": ("open-sessions", "Sessions"),
                "LOGS": ("open-logs", "Logs"),
                "STORAGE": ("open-storage", "Storage"),
                "BACKUPS": ("open-backups", "Backup/Restore"),
                "TERMINALS": ("open-terminals", "Terminals"),
            },
        )
        package = sys.modules[placement.__package__]
        for panel in panels:
            role = panel.value[0]
            deadline = monotonic() + 5
            changed_path = (*_HIT[:-1], ("fixture", "/replacement"))
            helper = SimpleNamespace(
                Panel=panels, hit=Mock(side_effect=[_HIT, _HIT, changed_path])
            )
            with (
                self.subTest(role=role),
                self._inert(_script() * 3) as (raw, _),
                self._source(raw, expected_hit=None) as (browser, tab),
                patch.object(package, "manager_panel_navigation", helper, create=True),
                placement.bind_click_scope(
                    browser,
                    tab,
                    session="2",
                    action_role=role,
                    point=_POINT,
                    deadline=deadline,
                ) as bound,
            ):
                self.assertEqual(bound.scope.role, role)
                with self.assertRaisesRegex(DeliveryUnverified, "placement-unverified"):
                    bound.recheck(deadline=deadline)
                self.assertEqual(helper.hit.call_count, 3)
                for seen in helper.hit.call_args_list:
                    self.assertEqual(seen.kwargs, {"panel": panel, "previous": None})

    def test_custom_panel_caption_or_action_is_refused_before_opening_a_socket(self):
        browser, tab = self._stocks()
        with patch.object(placement, "_account", side_effect=AssertionError):
            for role in (
                "Status",
                "Backup/Restore",
                "open-backup",
                "open-restore",
                "open-custom",
            ):
                with self.subTest(role=role), self.assertRaises(DeliveryUnverified):
                    with placement.bind_click_scope(
                        browser,
                        tab,
                        session="2",
                        action_role=role,
                        point=_POINT,
                        deadline=monotonic() + 5,
                    ):
                        self.fail("unreviewed panel action accepted")

    def test_check_original_turn_rechecks_the_same_exact_session_and_button(self):
        generation = "a" * 32
        native_origin = f"http://native.{generation}.localhost:3002"
        root = "sesReviewed"
        deadline = monotonic() + 5
        from tools.studio_installed_fixture import x11_input as actor

        check_button = object()
        with (
            self._inert(_script() * 2 + _script()[:14]) as (raw, _),
            self._source(raw, expected_hit=None) as (browser, tab),
            patch.object(
                actor, "_ViewButton", SimpleNamespace(CHECK_ORIGINAL=check_button)
            ),
            patch.object(
                actor,
                "_view_hit",
                side_effect=[
                    _HIT,
                    _HIT,
                    stock_window.WindowUnverified("different session"),
                ],
            ) as hit,
        ):
            tab._url = f"http://manager.{generation}.localhost:3001/studio"
            original = stock_window._original_session_url(tab._url, native_origin, root)
            with placement.bind_click_scope(
                browser,
                tab,
                session="2",
                action_role="check-original-turn",
                point=_POINT,
                native_origin=native_origin,
                root=root,
                deadline=deadline,
            ) as bound:
                scope = bound.scope
                self.assertEqual(scope.role, "check-original-turn")
                with self.assertRaises(DeliveryUnverified):
                    bound.recheck(deadline=deadline)
                with self.assertRaises(DeliveryUnverified):
                    bound.recheck(deadline=deadline)
            self.assertEqual(hit.call_count, 3)
            for seen in hit.call_args_list:
                self.assertEqual(
                    seen.args, (tab._manager, check_button, scope.target, deadline)
                )
                self.assertEqual(
                    seen.kwargs, {"enabled": True, "original_url": original}
                )

    def test_check_original_turn_requires_a_complete_same_manager_native_route(self):
        browser, tab = self._stocks()
        generation = "a" * 32
        tab._url = f"http://manager.{generation}.localhost:3001/studio"
        admitted_origin = f"http://native.{generation}.localhost:3002"
        foreign_origin = f"http://native.{'b' * 32}.localhost:3002"
        with patch.object(placement, "_account", side_effect=AssertionError):
            for origin, root in (
                (None, "sesReviewed"),
                (admitted_origin, None),
                (foreign_origin, "sesReviewed"),
                (admitted_origin, "wrong"),
            ):
                with (
                    self.subTest(origin=origin, root=root),
                    self.assertRaises(DeliveryUnverified),
                ):
                    with placement.bind_click_scope(
                        browser,
                        tab,
                        session="2",
                        action_role="check-original-turn",
                        point=_POINT,
                        deadline=monotonic() + 5,
                        native_origin=origin,
                        root=root,
                    ):
                        self.fail("unbound Original route accepted")

    def test_actor_recheck_refuses_changed_viewport_before_emitting_arm(self):
        deadline = monotonic() + 5
        with self._inert(_script() * 2 + _script(width=880)) as (raw, _):
            with (
                self._source(raw) as (browser, tab),
                placement.bind_click_scope(
                    browser,
                    tab,
                    session="2",
                    action_role="primary",
                    point=_POINT,
                    deadline=deadline,
                ) as bound,
            ):
                actor, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                expiry = monotonic_ns() + 3 * trace._NS
                config = trace._CONFIG.pack(
                    expiry,
                    bytes(range(16)),
                    _XORG_PID,
                    _BASE,
                    2,
                    _WINDOW,
                    _ROOT,
                    *(v << 16 for v in (*_POINT, *_LOCAL)),
                    _XI,
                    _MASTER,
                    _SOURCE,
                )
                plan = trace.ProbePlan(_XORG_PID, -1, config)
                with (
                    actor,
                    peer,
                    patch.object(supervisor, "_account", return_value=(1000, 1000)),
                    patch.object(supervisor, "_actor_wire"),
                    patch.object(supervisor.loader, "_live_pidfd"),
                    patch.object(trace, "_stock_elf", side_effect=AssertionError),
                    supervisor.approved_actor(
                        actor,
                        supervisor_pid=3,
                        supervisor_pidfd=-1,
                        placement=bound,
                        deadline=expiry,
                    ),
                ):
                    with self.assertRaisesRegex(
                        DeliveryUnverified, "placement-unverified"
                    ):
                        with supervisor.loader.arm_probe(plan, action_role="primary"):
                            self.fail("changed placement armed")
                    peer.settimeout(1)
                    self.assertEqual(peer.recv(1), b"")
                with self.assertRaises(DeliveryUnverified):
                    bound.recheck(deadline=deadline)

    def test_actor_refuses_a_handwritten_scope(self):
        actor, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with actor, peer:
            with self.assertRaises(DeliveryUnverified):
                with supervisor.approved_actor(
                    actor,
                    supervisor_pid=3,
                    supervisor_pidfd=-1,
                    placement=supervisor.ClickScope(
                        "brave",
                        "show-panels",
                        "2",
                        ":4",
                        _XORG_PID,
                        Target(_BROWSER_PID, _BASE, _WINDOW, _ROOT, *_POINT),
                        _MASK,
                        _LOCAL,
                        _XI,
                        (_MASTER, _SOURCE),
                    ),
                    deadline=1,
                ):
                    self.fail("unmeasured placement bound")
            self.assertEqual(peer.recv(1), b"")

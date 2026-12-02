"""Synthetic protocol/identity qualification; never connect to a real display."""

from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import socket
import stat
from struct import pack, unpack_from
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tools.studio_installed_fixture import stock_browser, stock_window
from tools.studio_installed_fixture import (
    x11_collect as collect,
    x11_delivery as delivery,
)
from test_studio_x11_delivery import (
    _CONTEXT,
    _RECORD,
    _TARGET,
    _XRES,
    _button,
    _record,
    _reply,
    _scope,
)


_COOKIE = b"synthetic-cookie"
_DISPLAY = ":0"
_MASK = 0x1FFFFF


def _due():
    return monotonic() + 10


def _auth(family=256, host=None, number=b"0", cookie=_COOKIE):
    if host is None:
        host = socket.gethostname().encode()
    fields = (host, number, b"MIT-MAGIC-COOKIE-1", cookie)
    return pack(">H", family) + b"".join(pack(">H", len(v)) + v for v in fields)


def _setup(base, *, root=_TARGET.root, screens=1, vendor=b"The X.Org Foundation"):
    header = pack("<IIIIHHBB10x", 123, base, _MASK, 0, len(vendor), 65535, screens, 1)
    screen = pack("<I35xB", root, 1)
    depth = pack("<BxH4x", 24, 1) + bytes(24)
    body = (
        header + vendor.ljust((len(vendor) + 3) & ~3, b"\0") + bytes(8) + screen + depth
    )
    return pack("<BBHHH", 1, 0, 11, 0, len(body) // 4) + body


class WireTests(unittest.TestCase):
    def test_setup_credentials_and_reply_sequence_on_owned_inert_socketpair(self):
        outbound, synthetic_server = socket.socketpair()
        with outbound, synthetic_server:
            synthetic_server.settimeout(1)
            self.assertEqual(
                collect._peer(outbound), (os.getpid(), os.getuid(), os.getgid())
            )
            raw = _reply(1, 0, pack("<I", _TARGET.window))
            synthetic_server.sendall(_setup(_CONTEXT - 1) + raw)
            wire = collect._Wire(outbound, _COOKIE, _due())
            expected_auth = (
                pack("<BBHHHHH", ord("l"), 0, 11, 0, 18, 16, 0)
                + b"MIT-MAGIC-COOKIE-1\0\0"
                + _COOKIE
            )
            self.assertEqual(
                wire.exchange(b"\x2b\x00\x01\x00", _due()),
                delivery.Exchange(b"\x2b\x00\x01\x00", 1, raw),
            )
            self.assertEqual(
                synthetic_server.recv(len(expected_auth) + 4, socket.MSG_WAITALL),
                expected_auth + b"\x2b\x00\x01\x00",
            )
            wire.quiet(_due())
            synthetic_server.shutdown(socket.SHUT_WR)
            with self.assertRaisesRegex(
                delivery.DeliveryUnverified, "unexpected-data-or-eof"
            ):
                wire.quiet(_due())

    def test_unrelated_setup_and_bad_reply_framing_refuse(self):
        for setup, reply in (
            (_setup(_CONTEXT - 1, screens=2), b""),
            (_setup(_CONTEXT - 1, vendor=b"Other display server"), b""),
            (_setup(_CONTEXT - 1), _reply(2, 0, b"")),
            (_setup(_CONTEXT - 1), pack("<BBHI24x", 1, 0, 1, 0x20000000)),
            (_setup(_CONTEXT - 1), _reply(1, 0, b"", b"A" * 4)[:-1]),
        ):
            with self.subTest(setup=bool(reply)):
                outbound, synthetic_server = socket.socketpair()
                with outbound, synthetic_server:
                    synthetic_server.sendall(setup + reply)
                    synthetic_server.shutdown(socket.SHUT_WR)
                    with self.assertRaises(delivery.DeliveryUnverified):
                        wire = collect._Wire(outbound, _COOKIE, _due())
                        wire.exchange(collect._FOCUS, _due())

    def test_exact_local_cookie_no_wildcard_duplicates_or_truncation(self):
        host = socket.gethostname().encode()
        self.assertEqual(
            collect._cookie(_auth(number=b"1") + _auth(), host, b"0"), _COOKIE
        )
        for data in (
            _auth() * 2,
            _auth() + _auth(family=65535),
            _auth() + b"\0",
            _auth(host=b"localhost"),
            _auth(cookie=b"not a cookie"),
        ):
            with (
                self.subTest(size=len(data)),
                self.assertRaisesRegex(
                    delivery.DeliveryUnverified, "authority-unverified"
                ),
            ):
                collect._cookie(data, host, b"0")

    def test_exact_gdm_cookie_uses_local_entry_and_requires_its_duplicate(self):
        host = socket.gethostname().encode()
        local = _auth(number=b"")
        duplicate = _auth(family=65535, number=b"")
        self.assertEqual(collect._gdm_cookie(local + duplicate, host), _COOKIE)
        for data in (
            local,
            duplicate,
            duplicate + local,
            local + duplicate + local,
            local + _auth(family=65535, number=b"", cookie=b"different-cookie"),
            local + _auth(family=65535, number=b"", host=host + b".foreign"),
            _auth() + duplicate,
            local + duplicate[:-1],
        ):
            with self.assertRaisesRegex(
                delivery.DeliveryUnverified, "authority-unverified"
            ):
                collect._gdm_cookie(data, host)
        with self.assertRaisesRegex(
            delivery.DeliveryUnverified, "authority-unverified"
        ):
            collect._cookie(local + duplicate, host, b"0")

    @unittest.skipUnless(
        os.getuid() != 0 and hasattr(os, "pidfd_open"),
        "unprivileged Linux pidfd required",
    )
    def test_server_pins_peer_real_inert_elf_and_socket_lifetime(self):
        executable = Path("/proc/self/exe").readlink()
        with TemporaryDirectory() as work, ExitStack() as stack:
            path = Path(work) / "inert-unix-listener"
            listener = stack.enter_context(
                socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            )
            listener.bind(str(path))
            listener.listen(1)
            client = stack.enter_context(
                socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            )
            client.settimeout(1)
            client.connect(str(path))
            socket_peer, _ = listener.accept()
            stack.enter_context(socket_peer)
            # Use an inert test process's executable as the only possible server.
            with (
                patch.object(collect, "_XORG", (executable,)),
                patch.object(stock_window, "_safe_system_file") as check,
            ):
                server = collect._Server(stack, path, client)
                self.assertEqual(server.peer[0], os.getpid())
                check.assert_called_once_with(executable)
                server.current()
                path.rename(path.with_name("displaced"))
                with self.assertRaises((delivery.DeliveryUnverified, OSError)):
                    server.current()

    def test_login_readback_refuses_wayland_remote_inactive_and_display_mismatch(self):
        bus = Mock()
        bus.lstat.return_value = SimpleNamespace(
            st_mode=stat.S_IFSOCK | 0o660, st_uid=0
        )
        bus.resolve.return_value = bus
        prefix = "/org/freedesktop/login1"
        uid = os.getuid()
        expected = {
            "User": f'(uo) {uid} "{prefix}/user/_{uid}"'.encode(),
            "Remote": b"b false",
            "Active": b"b true",
            "Type": b's "x11"',
            "Class": b's "user"',
            "Seat": f'(so) "seat0" "{prefix}/seat/seat0"'.encode(),
            "Display": b's ":0"',
            "VTNr": b"u 2",
        }
        cases = (
            (None, None),
            ("Type", b's "wayland"'),
            ("Remote", b"b true"),
            ("Active", b"b false"),
            ("Display", b's ":1"'),
            ("GetSessionByPID", f'o "{prefix}/session/c13"'.encode()),
        )
        for wrong, replacement in cases:

            def read(command, _deadline):
                self.assertIn("--auto-start=no", command)
                if command[-1] == "c12":
                    self.assertEqual(command[-3:-1], ["GetSession", "s"])
                    return f'o "{prefix}/session/c12"'.encode()
                if command[-1] == "55":
                    self.assertEqual(command[-3:-1], ["GetSessionByPID", "u"])
                    if wrong == "GetSessionByPID":
                        return replacement
                    return f'o "{prefix}/session/c12"'.encode()
                name = command[-1]
                return replacement if name == wrong else expected[name]

            with (
                self.subTest(wrong=wrong),
                patch.object(collect, "_SYSTEM_BUS", bus),
                patch.object(stock_window, "_safe_system_file"),
                patch.object(stock_window, "_file_stamp", return_value=(1, 2)),
                patch.object(stock_window, "_output", side_effect=read),
            ):
                if wrong:
                    with self.assertRaisesRegex(
                        delivery.DeliveryUnverified, "session-unverified"
                    ):
                        collect._login_session("c12", ":0", _due(), server_pid=55)
                else:
                    self.assertEqual(
                        collect._login_session("c12", ":0", _due(), server_pid=55),
                        (f"{prefix}/session/c12", b"u 2", (1, 2)),
                    )


class Peer:
    """A fragmented test peer which emits only authored raw bytes in response."""

    def __init__(self, server, name, base):
        self.server, self.name, self.base = server, name, base
        self.sequence = 0
        self.buffer = bytearray()
        self.authenticated = self.closed = False

    def setblocking(self, _blocking):
        pass

    def settimeout(self, seconds):
        assert 0 < seconds <= collect._MAX_SECONDS

    def recv(self, count, flags=0):
        if flags == socket.MSG_PEEK:
            if self.buffer:
                return bytes(self.buffer[:1])
            raise BlockingIOError()
        if not self.buffer:
            raise TimeoutError("synthetic transport stall")
        n = min(count, 7)
        data = bytes(self.buffer[:n])
        del self.buffer[:n]
        return data

    def close(self):
        self.closed = True
        self.server.trace.append(("close", self.name))

    def sendall(self, request):
        server = self.server
        if not self.authenticated:
            assert request[-16:] == _COOKIE
            self.authenticated = True
            self.buffer.extend(_setup(self.base))
            return
        self.sequence += 1
        major, minor = request[:2]
        assert len(request) == 4 * unpack_from("<H", request, 2)[0]
        server.trace.append((self.name, major, minor))
        seq = self.sequence
        if major == 98:
            name = request[8:].rstrip(b"\0")
            opcode = {b"X-Resource": _XRES, b"RECORD": _RECORD}[name]
            self.buffer.extend(_reply(seq, 0, bytes((1, opcode))))
        elif major == 43:
            self.buffer.extend(_reply(seq, 0, pack("<I", _TARGET.window)))
        elif major == 14:
            assert unpack_from("<I", request, 4)[0] == _TARGET.window
            width = 64 if server.fault == "unrelated window viewport" else 140
            self.buffer.extend(
                _reply(seq, 24, pack("<IhhHH", _TARGET.root, 0, 0, width, 140))
            )
        elif major == 40:
            assert unpack_from("<IIhh", request, 4) == (
                _TARGET.window,
                _TARGET.root,
                0,
                0,
            )
            self.buffer.extend(_reply(seq, 1, bytes(8)))
        elif major == 38:
            xid = unpack_from("<I", request, 4)[0]
            child = _TARGET.window if xid == _TARGET.root else 0
            if server.fault == "wrong leaf" and child:
                child += 1
            self.buffer.extend(
                _reply(seq, 1, pack("<IIhhhhH", _TARGET.root, child, 34, 56, 1, 2, 0))
            )
        elif major in (_XRES, _RECORD) and minor == 0:
            shape = pack("<HH", 1, 2 if major == _XRES else 13)
            self.buffer.extend(_reply(seq, 0, shape))
        elif major == _RECORD and minor in (1, 5, 6, 7):
            server.record_action(self, request)
        else:
            pid = _TARGET.pid + (server.fault == "wrong pid")
            expected = _scope(
                seq,
                pid=pid,
                global_device=server.fault == "device range",
                map_state=1
                if (server.fault == "unmapped after" and server.acted)
                else 2,
            )
            row = {
                (_XRES, 1): expected.clients,
                (_XRES, 4): expected.local_pid,
                (3, 0): expected.attributes,
                (_RECORD, 4): expected.context,
            }[(major, minor)]
            assert request == row.request
            raw = row.reply[:2] + pack("<H", seq) + row.reply[4:]
            self.buffer.extend(raw)


class SyntheticServer:
    def __init__(self, fault):
        self.fault = fault
        self.control = Peer(self, "control", _CONTEXT - 1)
        self.data = Peer(self, "data", 0x4000000)
        self.trace = []
        self.acted = self.enabled = False
        self.pending = iter((self.control, self.data))
        self.authority = None

    def open(self, files, path, _deadline):
        assert path == Path("/tmp/.X11-unix/X0")
        side = next(self.pending)
        files.callback(side.close)
        return side

    def record_action(self, side, request):
        minor = request[1]
        assert unpack_from("<I", request, 4)[0] == _CONTEXT
        if minor == 1:
            assert side is self.control and len(request) == 120
            assert unpack_from("<B3xIII", request, 8) == (
                0,
                1,
                4,
                _TARGET.resource_base,
            )
            assert request[24:] == bytes.fromhex(
                "0101 0000000000000000000000000000 0405 000000000001"
                "0000 0000000000000000000000000000 1112 000000000000"
                "0000 0000000000000000000000000000 1515 000000000000"
                "0000 0000000000000000000000000000 2323 000000000000"
            )
        elif minor == 5:
            assert side is self.data and not self.enabled
            self.enabled = True
            self.data.buffer.extend(_record(4, 100, sequence=side.sequence))
            if self.fault == "early pair":
                self.data.buffer.extend(
                    _record(0, 123, _button(4, 110), sequence=side.sequence)
                )
        elif minor == 6:
            assert side is self.control and self.enabled
            self.enabled = False
            end = _record(5, 140, sequence=self.data.sequence)
            self.data.buffer.extend(end * (2 if self.fault == "trailing end" else 1))
        else:
            assert side is self.control and not self.enabled

    def gesture(self):
        assert self.enabled
        self.acted = True
        if self.fault == "authority changed":
            path = self.authority
            path.rename(path.with_name("displaced"))
            path.write_bytes(_auth())
        if self.fault == "no core pair":
            return
        events = _button(4, 110) + _button(5, 120)
        if self.fault == "xi2":
            events = pack("<BBHI24x", 35, 131, 0, 16) + events
        self.data.buffer.extend(_record(0, 123, events, sequence=self.data.sequence))


class CollectorTests(unittest.TestCase):
    @contextmanager
    def fixture(self, fault=None):
        server = SyntheticServer(fault)
        browser = object.__new__(stock_browser.StockBrowser)
        browser._binding = browser._navigation_started = True
        browser._home, browser._desktop = Path("/fixture-home"), {}
        binding = object.__new__(stock_window._WindowBinding)
        binding._anchors = SimpleNamespace(bus_id="original-bus", document=object())
        binding._child = SimpleNamespace(pid=_TARGET.pid)
        peer = (55, os.getuid(), os.getgid())
        read = Mock()
        read.bus_id.return_value = "original-bus"

        def extent(*args):
            self.assertEqual(
                args,
                (
                    "call",
                    binding._anchors.document,
                    "org.a11y.atspi.Component",
                    "GetExtents",
                    b"(iiii)",
                    "u",
                    "0",
                ),
            )
            if fault == "wrong document extent":
                return b"0 0 1 1"
            if fault == "changed document extent" and server.acted:
                return b"0 0 100 200"
            return b"0 0 100 100"

        read._query.side_effect = extent

        @contextmanager
        def pinned(_binding, *, deadline):
            self.assertIs(_binding, binding)
            self.assertGreater(deadline, monotonic())
            yield read

        def current_peer(side):
            return (peer[0] + 1, *peer[1:]) if fault == "other peer" else peer

        def session(_session, _display, _deadline, *, server_pid=None):
            self.assertIn(server_pid, (None, peer[0]))
            return (
                "different-session"
                if fault == "session changed" and server.acted
                else "session"
            )

        with TemporaryDirectory() as work, ExitStack() as stack:
            auth = Path(work).resolve() / ".Xauthority"
            auth.write_bytes(_auth())
            auth.chmod(0o600)
            server.authority = auth
            env = {
                "DISPLAY": _DISPLAY,
                "XAUTHORITY": str(auth),
                "XDG_SESSION_TYPE": "x11",
            }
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
                (collect, "_login_session", {"side_effect": session}),
                (collect, "_connect", {"side_effect": server.open}),
                (collect, "_Server", {"return_value": Mock(peer=peer)}),
                (collect, "_peer", {"side_effect": current_peer}),
            ):
                stack.enter_context(patch.object(obj, name, **args))

            def observe():
                return collect.collect_click(
                    browser,
                    binding,
                    session="c12",
                    window=_TARGET.window,
                    point=(34, 56),
                    deadline=_due(),
                )

            yield server, observe, read._query

    def test_receipt_requires_scope_before_acting_and_both_stream_barriers(self):
        with self.fixture() as (server, observe, extents):
            with observe() as observation:
                self.assertEqual(server.trace.count(("control", _RECORD, 4)), 1)
                with self.assertRaises(delivery.DeliveryUnverified):
                    _ = observation.receipt
                with self.assertRaises(delivery.DeliveryUnverified), observe():
                    self.fail("A second simultaneous context was admitted")
                server.gesture()
            self.assertEqual(
                server.trace[-7:],
                [
                    ("control", _RECORD, 4),
                    ("control", _RECORD, 6),
                    ("data", 43, 0),
                    ("control", _RECORD, 7),
                    ("control", 43, 0),
                    ("close", "data"),
                    ("close", "control"),
                ],
            )
            self.assertEqual(extents.call_count, 2)
            self.assertEqual(
                observation.receipt, delivery.DeliveredPair(_TARGET, 110, 120)
            )

    def test_failures_never_hand_back_a_delivery_receipt(self):
        before = {
            "wayland",
            "other peer",
            "wrong pid",
            "wrong leaf",
            "wrong document extent",
            "unrelated window viewport",
            "device range",
            "early pair",
        }
        after = {
            "no core pair",
            "xi2",
            "trailing end",
            "unmapped after",
            "changed document extent",
            "session changed",
            "authority changed",
        }
        for fault in sorted(before | after):
            with self.subTest(fault=fault), self.fixture(fault) as (server, observe, _):
                observation = None
                with self.assertRaises(delivery.DeliveryUnverified):
                    with observe() as observation:
                        server.gesture()
                self.assertEqual(server.acted, fault in after)
                if observation is not None:
                    with self.assertRaises(delivery.DeliveryUnverified):
                        _ = observation.receipt
                if fault == "wayland":
                    self.assertFalse(server.trace)
                else:
                    self.assertTrue(server.control.closed and server.data.closed)
                if fault in (
                    "wrong pid",
                    "wrong leaf",
                    "wrong document extent",
                    "unrelated window viewport",
                ):
                    self.assertNotIn(("control", _RECORD, 1), server.trace)
                if fault == "other peer":
                    self.assertFalse(
                        server.control.authenticated or server.data.authenticated
                    )

    def test_actor_cancellation_closes_owned_connections_without_faking_end(self):
        with self.fixture() as (server, observe, _):
            with self.assertRaises(KeyboardInterrupt):
                with observe() as observation:
                    raise KeyboardInterrupt
            self.assertTrue(server.control.closed and server.data.closed)
            self.assertNotIn(("control", _RECORD, 6), server.trace)
            with self.assertRaises(delivery.DeliveryUnverified):
                _ = observation.receipt

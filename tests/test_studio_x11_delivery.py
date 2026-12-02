"""Authored wire cases for the frozen fixture batch; no display connection."""

from dataclasses import replace
from struct import pack
import unittest

from tools.studio_installed_fixture import x11_delivery as delivery


_XRES, _RECORD = 148, 149
_CONTEXT = 0x3000001
_ENABLE = 84
_TARGET = delivery.Target(123, 0x2000000, 0x2000042, 0x510, 34, 56)


def _reply(sequence, detail, fixed, payload=b""):
    return (
        pack("<BBHI", 1, detail, sequence, len(payload) // 4)
        + fixed.ljust(24, b"\0")
        + payload
    )


def _record(kind, time, payload=b"", *, base=None, sequence=_ENABLE, flags=0):
    if base is None:
        base = 0 if kind in (4, 5) else _TARGET.resource_base
    header = pack("<BB2xIII", flags, 0, base, time, 144)
    return _reply(sequence, kind, header, payload)


def _button(
    kind, time, *, window=_TARGET.window, root=_TARGET.root, child=0, x=_TARGET.root_x
):
    state = 0x100 if (kind & 0x7F) == 5 else 0
    return pack(
        "<BBHIIIIhhhhHBB",
        kind,
        1,
        21,
        time,
        root,
        window,
        child,
        x,
        _TARGET.root_y,
        2,
        3,
        state,
        1,
        0,
    )


def _range(*, request=(0, 0), event=(0, 0), device=(0, 0), died=0):
    return bytes(request) + bytes(14) + bytes(event + device) + bytes((0, 0, 0, died))


def _scope(
    seq=10,
    *,
    pid=_TARGET.pid,
    base=_TARGET.resource_base,
    mask=0x1FFFFF,
    context=_CONTEXT,
    global_device=False,
    map_state=2,
):
    def exchange(offset, request, detail, fixed, payload=b""):
        sequence = seq + offset
        return delivery.Exchange(
            request, sequence, _reply(sequence, detail, fixed, payload)
        )

    ranges = b"".join(
        (
            _range(request=(1, 1), event=(4, 5), died=1),
            _range(event=(17, 18)),
            _range(event=(21, 21)),
            _range(event=(35, 35), device=(4, 5) if global_device else (0, 0)),
        )
    )
    return delivery.Scope(
        exchange(
            0,
            pack("<BBH", _XRES, 1, 1),
            0,
            pack("<I", 2),
            pack("<IIII", 0x400000, 0x1FFFFF, base, mask),
        ),
        exchange(
            1,
            pack("<BBHIII", _XRES, 4, 4, 1, _TARGET.resource_base, 2),
            0,
            pack("<I", 1),
            pack("<IIII", base, 2, 4, pid),
        ),
        exchange(
            2,
            pack("<BBHI", 3, 0, 2, _TARGET.window),
            0,
            pack("<IH12xBBI", 43, 1, map_state, 0, 50),
            bytes(12),
        ),
        exchange(
            3,
            pack("<BBHI", _RECORD, 4, 2, context),
            1,
            pack("<B3xI", 0, 1),
            pack("<II", base, 4) + ranges,
        ),
    )


class CoreDeliveryTests(unittest.TestCase):
    def candidate(self):
        return delivery.RecordDelivery(
            _TARGET,
            xres_opcode=_XRES,
            record_opcode=_RECORD,
            context=_CONTEXT,
            enable_request=pack("<BBHI", _RECORD, 5, 2, _CONTEXT),
            enable_sequence=_ENABLE,
        )

    def scoped(self, time=100):
        candidate = self.candidate()
        candidate.feed_reply(_record(4, time))
        candidate.check_scope(_scope())
        return candidate

    def pair(self, candidate):
        candidate.feed_reply(_record(0, 123, _button(4, 110) + _button(5, 120)))

    def test_scoped_delivery_and_batched_reply(self):
        candidate = self.scoped()
        # A creation for a different owned XID is not replacement.
        candidate.feed_reply(
            _record(1, 104, pack("<BBHII20x", 1, 0, 8, 0x2000043, _TARGET.root))
        )
        self.pair(candidate)
        candidate.check_scope(_scope(20))
        candidate.feed_reply(_record(5, 140))
        result = candidate.finish()
        self.assertEqual(
            (result.target, result.press_server_time, result.release_server_time),
            (_TARGET, 110, 120),
        )
        with self.assertRaisesRegex(delivery.DeliveryUnverified, "delivery-incomplete"):
            candidate.finish()

    def test_server_timestamp_wrap(self):
        candidate = self.scoped(0xFFFFFFFE)
        candidate.feed_reply(_record(0, 6, _button(4, 0xFFFFFFFF)))
        candidate.feed_reply(_record(0, 10, _button(5, 7)))
        candidate.check_scope(_scope(20))
        candidate.feed_reply(_record(5, 15))
        self.assertEqual(candidate.finish().release_server_time, 7)

    def test_missing_or_unrelated_start_cannot_be_repaired(self):
        for packet in (
            _record(0, 110, _button(4, 110)),
            _record(4, 100, sequence=_ENABLE + 1),
            _record(4, 100, bytes(4)),
            _record(4, 100, flags=1),
        ):
            with self.subTest(packet=packet):
                candidate = self.candidate()
                with self.assertRaises(delivery.DeliveryUnverified):
                    candidate.feed_reply(packet)
                with self.assertRaisesRegex(
                    delivery.DeliveryUnverified, "stream-closed"
                ):
                    candidate.feed_reply(_record(4, 100))

    def test_no_scope_inferred_from_start(self):
        candidate = self.candidate()
        candidate.feed_reply(_record(4, 100))
        with self.assertRaisesRegex(delivery.DeliveryUnverified, "button-order"):
            self.pair(candidate)

    def test_control_refusals(self):
        original = _scope()
        wrong_sequence = replace(
            original, local_pid=replace(original.local_pid, sequence=99)
        )
        for scope in (
            _scope(pid=_TARGET.pid + 1),
            _scope(base=_TARGET.resource_base + 0x200000),
            _scope(context=_CONTEXT + 1),
            _scope(global_device=True),
            _scope(map_state=1),
            wrong_sequence,
        ):
            with self.subTest(scope=scope):
                candidate = self.candidate()
                candidate.feed_reply(_record(4, 100))
                with self.assertRaises(delivery.DeliveryUnverified):
                    candidate.check_scope(scope)

    def test_wrong_recipient_and_global_events(self):
        for packet in (
            _record(0, 112, _button(4, 110), base=0),
            _record(0, 112, _button(4, 110), base=0x2200000),
            _record(0, 112, _button(4, 110, window=_TARGET.window + 1)),
            _record(0, 112, _button(4, 110, root=_TARGET.root + 1)),
            _record(0, 112, _button(4, 110, child=_TARGET.window + 1)),
            _record(0, 112, _button(4, 110, x=_TARGET.root_x + 1)),
            _record(0, 112, _button(0x84, 110)),
        ):
            with (
                self.subTest(packet=packet),
                self.assertRaises(delivery.DeliveryUnverified),
            ):
                self.scoped().feed_reply(packet)

    def test_xi2_is_never_split_into_core_events(self):
        generic_with_core_shaped_tail = (
            pack("<BBHI24x", 35, 131, 0, 16) + _button(4, 110) + _button(5, 120)
        )
        for payload in (
            generic_with_core_shaped_tail,
            generic_with_core_shaped_tail[:32],
        ):
            with self.subTest(payload=payload):
                with self.assertRaisesRegex(
                    delivery.DeliveryUnverified, "xi2-framing-unsupported"
                ):
                    self.scoped().feed_reply(_record(0, 123, payload))

    def test_window_and_client_lifetime_changes(self):
        for packet in (
            _record(2, 125, bytes(8)),
            _record(3, 125),
            _record(1, 125, pack("<BBHII20x", 1, 0, 8, _TARGET.window, _TARGET.root)),
            _record(0, 125, pack("<B3xII20x", 17, _TARGET.window, _TARGET.window)),
            _record(0, 125, pack("<B3xII20x", 18, _TARGET.window, _TARGET.window)),
            _record(0, 125, pack("<B3xII20x", 21, _TARGET.window, _TARGET.window)),
        ):
            with self.subTest(packet=packet):
                candidate = self.scoped()
                self.pair(candidate)
                candidate.check_scope(_scope(20))
                with self.assertRaisesRegex(
                    delivery.DeliveryUnverified, "lifetime-changed"
                ):
                    candidate.feed_reply(packet)

    def test_missing_duplicate_reversed_or_truncated_delivery(self):
        for packet in (
            _record(0, 123, _button(5, 120) + _button(4, 110)),
            _record(0, 123, _button(4, 110) * 2),
            _record(0, 123, _button(4, 110) + _button(5, 120) * 2),
            _record(0, 123, _button(4, 110)[:20]),
            _record(0, 123, _button(4, 110))[:-1],
            _record(0, 123, _button(4, 99) + _button(5, 120)),
        ):
            with (
                self.subTest(packet=packet),
                self.assertRaises(delivery.DeliveryUnverified),
            ):
                self.scoped().feed_reply(packet)
        candidate = self.scoped()
        candidate.feed_reply(_record(0, 113, _button(4, 110)))
        with self.assertRaisesRegex(delivery.DeliveryUnverified, "delivery-incomplete"):
            candidate.finish()

    def test_end_requires_fresh_scope_and_no_trailing_reply(self):
        candidate = self.scoped()
        self.pair(candidate)
        with self.assertRaisesRegex(delivery.DeliveryUnverified, "end-unverified"):
            candidate.feed_reply(_record(5, 140))
        for stale_or_changed in (_scope(), _scope(20, mask=0xFFFFF)):
            candidate = self.scoped()
            self.pair(candidate)
            with self.assertRaises(delivery.DeliveryUnverified):
                candidate.check_scope(stale_or_changed)
        candidate = self.scoped()
        self.pair(candidate)
        candidate.check_scope(_scope(20))
        candidate.feed_reply(_record(5, 140))
        with self.assertRaisesRegex(delivery.DeliveryUnverified, "stream-closed"):
            candidate.feed_reply(_record(5, 141))
        with self.assertRaisesRegex(delivery.DeliveryUnverified, "delivery-incomplete"):
            candidate.finish()

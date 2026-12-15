"""Fixture-only raw X11 delivery verifier. Does not connect or dispatch input.

The future collector must supply complete, unmodified replies from the same
trusted local disposable Xorg server: one little-endian control connection and
one dedicated little-endian RECORD data connection. This decoder cannot
authenticate supplied bytes or substitute for live pidfd/AT-SPI checks.
"""

from dataclasses import dataclass
from struct import pack, unpack_from


_HEADER = 32
_MAX_REPLY = 4096
_MAX_RECORD_BYTES = 16384
_MAX_SERVER_MS = 5000
_MAX_PAIR_MS = 1000
_CARD32 = 0xFFFFFFFF

# RECORD 1.13 reply categories.
_FROM_SERVER, _FROM_CLIENT, _CLIENT_STARTED, _CLIENT_DIED, _START, _END = range(6)
# X11 core events. Include GenericEvent in the scope so a reported XGE
# element cannot silently pass as core input; we do not decode XI2 here.
_PRESS, _RELEASE, _GENERIC = 4, 5, 35
_STRUCTURE = frozenset((17, 18, 21))  # DestroyNotify, UnmapNotify, ReparentNotify
_DELIVERED = _STRUCTURE | {_PRESS, _RELEASE, _GENERIC}
_CREATE_WINDOW = 1


class DeliveryUnverified(ValueError):
    """Fixed refusal category; no raw display or protocol data."""


def _require(condition, reason):
    if not condition:
        raise DeliveryUnverified(reason)


def _uint(value, maximum):
    return type(value) is int and 0 <= value <= maximum


def _u16(data, offset):
    return unpack_from("<H", data, offset)[0]


def _u32(data, offset):
    return unpack_from("<I", data, offset)[0]


def _reply(data, sequence):
    _require(
        type(data) is bytes
        and _HEADER <= len(data) <= _MAX_REPLY
        and data[0] == 1
        and _u16(data, 2) == sequence
        and _HEADER + 4 * _u32(data, 4) == len(data),
        "x11-reply-unverified",
    )
    return data


@dataclass(frozen=True, repr=False, slots=True)
class Target:
    """The reviewed recipient XID and point, selected before observing input."""

    pid: int
    resource_base: int
    window: int
    root: int
    root_x: int
    root_y: int


@dataclass(frozen=True, repr=False, slots=True)
class Exchange:
    """One exact request and its reply from the control connection."""

    request: bytes
    sequence: int  # low 16 bits, from that connection, not guessed from a reply
    reply: bytes


@dataclass(frozen=True, repr=False, slots=True)
class Scope:
    """Control exchanges, in order, while the scoped RECORD context is enabled."""

    clients: Exchange
    local_pid: Exchange
    attributes: Exchange
    context: Exchange


@dataclass(frozen=True, repr=False, slots=True)
class DeliveredPair:
    """Core delivery to one X connection and event XID, not a Send receipt."""

    target: Target
    press_server_time: int
    release_server_time: int


def _scope(scope, target, xres_opcode, record_opcode, context, previous):
    _require(type(scope) is Scope, "x11-scope-unverified")

    def exchange(row, request):
        nonlocal previous
        _require(
            type(row) is Exchange
            and type(row.request) is bytes
            and row.request == request
            and _uint(row.sequence, 0xFFFF)
            and (previous is None or 0 < (row.sequence - previous) % 65536 < 32768),
            "x11-control-exchange-unverified",
        )
        previous = row.sequence
        return _reply(row.reply, row.sequence)

    clients = exchange(scope.clients, pack("<BBH", xres_opcode, 1, 1))
    count = _u32(clients, 8)
    _require(
        0 < count <= 128 and len(clients) == _HEADER + 8 * count,
        "x11-xres-clients-unverified",
    )
    ranges = [
        unpack_from("<II", clients, offset)
        for offset in range(_HEADER, len(clients), 8)
    ]
    owners = [(base, mask) for base, mask in ranges if base == (target.window & ~mask)]
    _require(
        len(owners) == 1
        and owners[0][0] == target.resource_base
        and owners[0][1] != 0
        and sum(base == target.resource_base for base, _ in ranges) == 1,
        "x11-xres-client-unverified",
    )
    pid = exchange(
        scope.local_pid,
        pack("<BBHIII", xres_opcode, 4, 4, 1, target.resource_base, 2),
    )
    _require(
        len(pid) == 48
        and _u32(pid, 8) == 1
        and unpack_from("<IIII", pid, _HEADER)
        == (target.resource_base, 2, 4, target.pid),
        "x11-xres-pid-unverified",
    )
    attributes = exchange(scope.attributes, pack("<BBHI", 3, 0, 2, target.window))
    _require(
        len(attributes) == 44
        and _u16(attributes, 12) == 1  # InputOutput
        and attributes[26] == 2,  # Viewable
        "x11-recipient-window-unverified",
    )
    state = exchange(scope.context, pack("<BBHI", record_opcode, 4, 2, context))
    _context_scope(state, target.resource_base)
    return previous, owners[0][1]


def _context_scope(state, resource_base):
    # GetContext may split or coalesce ranges. Compare the represented sets,
    # including zero device ranges, rather than one serialized range ordering.
    _require(
        len(state) >= 40
        and state[1] == 1
        and state[8] == 0  # no optional per-element headers
        and _u32(state, 12) == 1
        and _u32(state, 32) == resource_base,
        "x11-record-scope-unverified",
    )
    count = _u32(state, 36)
    _require(
        0 < count <= 16 and len(state) == 40 + 24 * count, "x11-record-scope-unverified"
    )
    requests, events = set(), set()
    died = False
    for offset in range(40, len(state), 24):
        row = state[offset : offset + 24]
        _require(
            row[2:16] == bytes(14)
            and row[18:22] == bytes(4)
            and row[22] in (0, 1)
            and row[23] in (0, 1),
            "x11-record-scope-unverified",
        )
        for first, last, selected in (
            (row[0], row[1], requests),
            (row[16], row[17], events),
        ):
            if first or last:
                _require(0 < first <= last, "x11-record-scope-unverified")
                selected.update(range(first, last + 1))
        died |= row[23] == 1
    _require(
        requests == {_CREATE_WINDOW} and events == _DELIVERED and died,
        "x11-record-scope-unverified",
    )


def _elapsed(later, earlier):
    return (later - earlier) & _CARD32


class RecordDelivery:
    """One attempt; positively scope it after Start and before disabling RECORD."""

    def __init__(
        self,
        target,
        *,
        xres_opcode,
        record_opcode,
        context,
        enable_request,
        enable_sequence,
    ):
        _require(
            type(target) is Target
            and _uint(target.pid, 0x7FFFFFFF)
            and target.pid > 0
            and all(
                _uint(xid, _CARD32) and xid > 0
                for xid in (target.resource_base, target.window, target.root, context)
            )
            and target.window != target.root
            and all(
                type(n) is int and -32768 <= n <= 32767
                for n in (target.root_x, target.root_y)
            )
            and all(
                _uint(opcode, 255) and opcode >= 128
                for opcode in (xres_opcode, record_opcode)
            )
            and xres_opcode != record_opcode
            and type(enable_request) is bytes
            and enable_request == pack("<BBHI", record_opcode, 5, 2, context)
            and _uint(enable_sequence, 0xFFFF),
            "x11-record-binding-unverified",
        )
        self._target = target
        self._xres_opcode, self._record_opcode, self._context = (
            xres_opcode,
            record_opcode,
            context,
        )
        self._enable_sequence = enable_sequence
        self._start_time = self._last_time = None
        self._before = self._after = None
        self._times = []
        self._received = 0
        self._ended = self._failed = self._finished = False

    def check_scope(self, scope):
        """Check first after Start, then after the pair, before RecordDisableContext."""
        try:
            _require(
                not (self._failed or self._ended or self._after)
                and self._start_time is not None
                and (
                    (self._before is None and not self._times)
                    or (self._before is not None and len(self._times) == 2)
                ),
                "x11-record-scope-order",
            )
            previous = None if self._before is None else self._before[0]
            verified = _scope(
                scope,
                self._target,
                self._xres_opcode,
                self._record_opcode,
                self._context,
                previous,
            )
            if self._before is None:
                self._before = verified
            else:
                _require(verified[1] == self._before[1], "x11-xres-client-changed")
                self._after = verified
        except DeliveryUnverified:
            self._failed = True
            raise

    def feed_reply(self, packet):
        """Consume exactly one complete raw RecordEnableContext reply, not callbacks."""
        try:
            _require(not (self._failed or self._ended), "x11-record-stream-closed")
            packet = _reply(packet, self._enable_sequence)
            self._received += len(packet)
            _require(self._received <= _MAX_RECORD_BYTES, "x11-record-stream-limit")
            self._record(packet)
        except DeliveryUnverified:
            self._failed = True
            raise

    def _record(self, packet):
        category, base, timestamp = packet[1], _u32(packet, 12), _u32(packet, 16)
        _require(packet[8:10] == b"\0\0", "x11-record-wire-profile-unverified")
        payload = packet[_HEADER:]
        if self._start_time is None:
            _require(
                category == _START and not payload and base == 0,
                "x11-record-start-unverified",
            )
            self._start_time = self._last_time = timestamp
            return
        _require(
            _elapsed(self._last_time, self._start_time)
            <= _elapsed(timestamp, self._start_time)
            <= _MAX_SERVER_MS,
            "x11-record-server-time-unverified",
        )
        self._last_time = timestamp
        if category == _END:
            _require(
                not payload and base == 0 and self._after is not None,
                "x11-record-end-unverified",
            )
            self._ended = True
            return
        _require(base == self._target.resource_base, "x11-record-recipient-unverified")
        _require(
            category not in (_CLIENT_STARTED, _CLIENT_DIED),
            "x11-record-client-lifetime-changed",
        )
        if category == _FROM_CLIENT:
            self._created_windows(payload)
        elif category == _FROM_SERVER:
            self._delivered(payload, timestamp)
        else:
            raise DeliveryUnverified("x11-record-category-unverified")

    def _created_windows(self, payload):
        _require(payload, "x11-record-create-window-unverified")
        offset = 0
        while offset < len(payload):
            _require(
                len(payload) - offset >= _HEADER and payload[offset] == _CREATE_WINDOW,
                "x11-record-create-window-unverified",
            )
            words = _u16(payload, offset + 2)
            mask = _u32(payload, offset + 28)
            _require(
                mask < (1 << 15)
                and words == 8 + mask.bit_count()
                and offset + 4 * words <= len(payload),
                "x11-record-create-window-unverified",
            )
            # Only this X client can allocate this XID. Even a failed
            # same-XID CreateWindow is sufficient uncertainty to refuse.
            _require(
                _u32(payload, offset + 4) != self._target.window,
                "x11-record-window-lifetime-changed",
            )
            offset += 4 * words

    def _delivered(self, payload, timestamp):
        _require(payload, "x11-record-event-unverified")
        for offset in range(0, len(payload), _HEADER):
            kind = payload[offset]
            _require(not kind & 0x80, "x11-record-sendevent-unverified")
            _require(kind != _GENERIC, "x11-record-xi2-framing-unsupported")
            _require(
                len(payload) - offset >= _HEADER and kind in _DELIVERED,
                "x11-record-event-unverified",
            )
            if kind in _STRUCTURE:
                _require(
                    _u32(payload, offset + 8) != self._target.window,
                    "x11-record-window-lifetime-changed",
                )
                continue
            self._button(payload, offset, kind, timestamp)

    def _button(self, payload, offset, kind, timestamp):
        expected = (_PRESS, _RELEASE)
        _require(
            self._before is not None
            and len(self._times) < len(expected)
            and kind == expected[len(self._times)],
            "x11-record-button-order",
        )
        time, root, window, child, x, y = unpack_from("<IIIIhh", payload, offset + 4)
        target = self._target
        _require(
            (root, window, child, x, y)
            == (target.root, target.window, 0, target.root_x, target.root_y)
            and payload[offset + 1] == 1  # primary logical button
            and payload[offset + 30] == 1  # same-screen
            and _u16(payload, offset + 28) == (0 if kind == _PRESS else 1 << 8),
            "x11-record-button-target-unverified",
        )
        _require(
            _elapsed(time, self._start_time) <= _elapsed(timestamp, self._start_time)
            and (not self._times or _elapsed(time, self._times[0]) <= _MAX_PAIR_MS),
            "x11-record-button-time-unverified",
        )
        self._times.append(time)

    def finish(self):
        """Call only after consuming the complete Enable reply stream."""
        if not self._ended or self._failed or self._finished:
            self._failed = True
            raise DeliveryUnverified("x11-record-delivery-incomplete")
        self._finished = True
        return DeliveredPair(self._target, *self._times)

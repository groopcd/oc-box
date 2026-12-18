"""Receive-only stock 2.4.1 SSE, on an already-counted native worker."""

import re
from time import monotonic

if __package__:
    from . import (
        web_guest_duplex_worker as wire,
        web_native_pair as native,
        web_studio_compat as compat,
    )
else:
    import web_guest_duplex_worker as wire
    import web_native_pair as native
    import web_studio_compat as compat

_valid_connected_data = compat.validate_sse_connected_data


_HEAD_END = b"\r\n\r\n"
_PREFIX_LIMIT = native._MAX_HEAD + 2 * wire.MAX_DATA
_EVENT_LIMIT = 4096
_CHUNK_LIMIT = 256 * 1024
_HEX = re.compile(rb"[0-9a-fA-F]{1,8}")
_EVENT_ID = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_DATE = re.compile(
    r"[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT"
)


def _check_head(raw, origin):
    status, headers, _ = native._reply(raw + _HEAD_END)
    if (
        status != 200
        or not raw.startswith(b"HTTP/1.1 200 OK\r\n")
        or headers.keys()
        - {
            "content-type",
            "transfer-encoding",
            "cache-control",
            "x-accel-buffering",
            "x-content-type-options",
            "connection",
            "date",
            "vary",
            "access-control-allow-origin",
            "access-control-allow-credentials",
            compat.CACHE_EXPOSE_HEADER,
        }
        or any(len(values) != 1 for values in headers.values())
        or headers.get("content-type")
        not in (
            ["text/event-stream"],
            ["text/event-stream; charset=utf-8"],
        )
        or headers.get("transfer-encoding") != ["chunked"]
        or headers.get("cache-control") != ["no-cache, no-transform"]
        or headers.get("x-accel-buffering") != ["no"]
        or headers.get("x-content-type-options") != ["nosniff"]
        or headers.get("connection", ["close"]) != ["close"]
        or headers.get("vary", ["Origin"])
        not in (["Origin"], ["Accept-Encoding, Origin"])
        or headers.get("access-control-allow-origin", [origin]) != [origin]
        or headers.get("access-control-allow-credentials", ["true"]) != ["true"]
        or not compat.valid_cache_exposure(headers)
        or ("date" in headers and _DATE.fullmatch(headers["date"][0]) is None)
    ):
        native._refuse()


class _Chunks:
    """Validate framing without holding a whole chunk or changing its bytes."""

    def __init__(self, after_connected=None):
        self._size = bytearray()
        self._remaining = 0
        self._suffix = b""
        self._last = False
        self.ended = False
        self._first = bytearray()
        self.connected = False
        self._after_connected = after_connected

    def _payload(self, data):
        if self.connected:
            if self._after_connected is not None:
                self._after_connected(data)
            return
        take = min(len(data), _EVENT_LIMIT - len(self._first))
        self._first.extend(data[:take])
        line, end, rest = self._first.partition(b"\n\n")
        if not end:
            if len(self._first) >= _EVENT_LIMIT:
                native._refuse()
            return
        if not line.startswith(b"data: ") or b"\n" in line:
            native._refuse()
        value = native.named_native_json(line[6:])
        if (
            type(value) is not dict
            or value.keys() != {"id", "type", "data"}
            or type(value["id"]) is not str
            or _EVENT_ID.fullmatch(value["id"]) is None
            or value["type"] != "server.connected"
            or not _valid_connected_data(value["data"])
        ):
            native._refuse()
        self.connected = True
        self._first.clear()
        if self._after_connected is not None:
            self._after_connected(bytes(rest) + data[take:])

    def feed(self, data):
        offset = 0
        while offset < len(data):
            if self.ended:
                native._refuse()
            if self._suffix:
                count = min(len(self._suffix), len(data) - offset)
                if data[offset : offset + count] != self._suffix[:count]:
                    native._refuse()
                self._suffix = self._suffix[count:]
                offset += count
                if self._last and not self._suffix:
                    self.ended = True
            elif self._remaining:
                count = min(self._remaining, len(data) - offset)
                payload = data[offset : offset + count]
                self._payload(payload)
                self._remaining -= count
                offset += count
                if not self._remaining:
                    self._suffix = b"\r\n"
            else:
                self._size.append(data[offset])
                offset += 1
                if len(self._size) > 10:
                    native._refuse()
                if self._size.endswith(b"\r\n"):
                    line = self._size[:-2]
                    if _HEX.fullmatch(line) is None:
                        native._refuse()
                    self._remaining = int(line, 16)
                    self._size.clear()
                    if self._remaining > _CHUNK_LIMIT:
                        native._refuse()
                    if not self._remaining:
                        self._last, self._suffix = True, b"\r\n"


class _Response:
    def __init__(self, origin, *, after_connected=None):
        self.origin = origin
        self.prefix = bytearray()
        self.chunks = None
        self._after_connected = after_connected

    def feed(self, frame):
        if self.prefix is None:
            self.chunks.feed(frame)
            return frame
        if len(frame) > _PREFIX_LIMIT - len(self.prefix):
            native._refuse()
        self.prefix.extend(frame)
        if self.chunks is None:
            end = self.prefix.find(_HEAD_END)
            if end < 0:
                if len(self.prefix) > native._MAX_HEAD + 3:
                    native._refuse()
                return None
            _check_head(bytes(self.prefix[:end]), self.origin)
            self.chunks = _Chunks(self._after_connected)
            self.chunks.feed(self.prefix[end + 4 :])
        else:
            self.chunks.feed(frame)
        if not self.chunks.connected:
            if self.chunks.ended:
                native._refuse()
            return None
        result = bytes(self.prefix)
        self.prefix = None
        return result


def pump(
    peer,
    request,
    origin,
    *,
    setup_deadline,
    deadline,
    alive,
    current,
    write,
):
    """Pump only the fixed event request and its checked chunked response.

    The counted caller alone owns cancellation, strict EOF and exact reap.
    No input arrives from the browser here.
    """
    response = _Response(origin)
    if not current(setup_deadline):
        return
    peer.open()
    while not peer.ready:
        if not alive(setup_deadline):
            return
        peer.advance(
            milliseconds=min(25, int(native._remaining(setup_deadline) * 1000))
        )
    if not current(setup_deadline) or not peer.send(request):
        native._refuse()

    checked_until = 0.0
    while True:
        limit = setup_deadline if response.prefix is not None else deadline
        if not alive(limit):
            return
        if monotonic() >= checked_until:
            if not current(limit):
                return
            checked_until = monotonic() + 1
        frame = peer.receive()
        if frame is not None:
            if peer._queued_data is not None:
                native._refuse()
            output = response.feed(frame)
            if output and not write(output, limit):
                return
            # Only credit a complete socket write or a bounded prefix copy.
            peer.consumed()
        elif peer.ended:
            if response.prefix is not None or not response.chunks.ended:
                native._refuse()
            return
        peer.advance(milliseconds=min(25, int(native._remaining(limit) * 1000)))

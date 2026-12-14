"""Fixed Studio terminal WebSocket envelope; not an authority or a route.

The manager acceptor must give the original registered worker the complete
request head, with no trailing bytes. The foreground admission must spend the
one-use challenge and proof against the exact document and accepted stream
before sending the upgrade reply. Only typed terminal records use this wire;
it never forwards a native frame, cookie or service credential.
"""

import base64
import binascii
from dataclasses import dataclass, field
from hashlib import sha1
import re
import struct
from threading import Lock

if __package__:
    from . import web_manager_terminal_commands as commands
else:
    import web_manager_terminal_commands as commands


PATH = b"/oc-box/studio/terminal"
CHALLENGE_PATH = PATH + b"/challenge"
PROTOCOL = b"oc-box.terminal.v1"
_START = b"GET " + PATH + b" HTTP/1.1"
_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_HOST = re.compile(rb"manager\.[0-9a-f]{32}\.localhost:([1-9][0-9]{0,4})")
_WORD = rb"([A-Za-z0-9_-]{42}[AEIMQUYcgkosw048])"
_PROOF = re.compile(
    re.escape(PROTOCOL) + rb" *, *oc-box\.proof\." + _WORD + rb"\." + _WORD
)
_HEADERS = frozenset(
    b"host origin connection upgrade sec-websocket-key sec-websocket-version "
    b"sec-websocket-protocol sec-websocket-extensions user-agent accept accept-language "
    b"accept-encoding pragma cache-control sec-fetch-site sec-fetch-mode sec-fetch-dest "
    b"sec-fetch-user sec-fetch-storage-access sec-gpc dnt priority save-data "
    b"upgrade-insecure-requests sec-ch-ua sec-ch-ua-mobile sec-ch-ua-platform "
    b"sec-ch-ua-platform-version sec-ch-ua-arch sec-ch-ua-bitness sec-ch-ua-model "
    b"sec-ch-ua-wow64 sec-ch-ua-full-version sec-ch-ua-full-version-list "
    b"sec-ch-prefers-color-scheme sec-ch-prefers-reduced-motion".split()
)
_HEAD_LIMIT = 8192
_FRAGMENT_LIMIT = 16


class TerminalBrowserError(ValueError):
    def __init__(self):
        super().__init__("Studio terminal browser transport refused.")


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class Upgrade:
    origin: str
    challenge: bytes
    proof: bytes
    reply: bytes
    _review_claim: Lock = field(default_factory=Lock, init=False)


def parse_upgrade(head, *, authority, origin):
    """Parse only the fixed manager-site upgrade, excluding the final CRLFs."""
    host = _HOST.fullmatch(authority) if type(authority) is bytes else None
    if (
        host is None
        or int(host[1]) > 65535
        or origin not in (b"http://" + authority, b"https://" + authority)
        or type(head) is not bytes
        or not 1 <= len(head) <= _HEAD_LIMIT - 4
    ):
        raise TerminalBrowserError()
    start, *lines = head.split(b"\r\n")
    if start != _START or not 1 <= len(lines) <= 32:
        raise TerminalBrowserError()
    fields = {}
    for line in lines:
        raw_name, colon, value = line.partition(b":")
        name = raw_name.lower()
        if (
            not colon
            or name not in _HEADERS
            or name in fields
            or any(not 32 <= ch <= 126 for ch in value)
        ):
            raise TerminalBrowserError()
        fields[name] = value.strip(b" ")
    proof = _PROOF.fullmatch(fields.get(b"sec-websocket-protocol", b""))
    key = fields.get(b"sec-websocket-key", b"")
    connection = tuple(
        part.strip(b" ") for part in fields.get(b"connection", b"").lower().split(b",")
    )
    if (
        fields.get(b"host") != authority
        or fields.get(b"origin") != origin
        or fields.get(b"upgrade", b"").lower() != b"websocket"
        or connection
        not in ((b"upgrade",), (b"keep-alive", b"upgrade"), (b"upgrade", b"keep-alive"))
        or fields.get(b"sec-websocket-version") != b"13"
        or proof is None
        or len(key) != 24
    ):
        raise TerminalBrowserError()
    try:
        raw = base64.b64decode(key, validate=True)
    except binascii.Error:
        raise TerminalBrowserError() from None
    if len(raw) != 16 or base64.b64encode(raw) != key:
        raise TerminalBrowserError()
    accept = base64.b64encode(sha1(key + _GUID, usedforsecurity=False).digest())
    return Upgrade(
        origin.decode("ascii"),
        *(base64.urlsafe_b64decode(word + b"=") for word in proof.groups()),
        b"HTTP/1.1 101 Switching Protocols\r\n"
        b"Connection: Upgrade\r\nUpgrade: websocket\r\n"
        b"Sec-WebSocket-Accept: " + accept + b"\r\n"
        b"Sec-WebSocket-Protocol: " + PROTOCOL + b"\r\n\r\n",
    )


def binary_record(parts):
    """Return one message without copying the projected viewport into a queue."""
    size = sum(map(len, parts))
    if size < 126:
        length = bytes((size,))
    elif size < 65536:
        length = b"\x7e" + struct.pack("!H", size)
    else:
        length = b"\x7f" + struct.pack("!Q", size)
    return (b"\x82" + length, *parts)


def read_command(read):
    """Read one bounded, masked binary message, with no persistent buffer.

    All frame fragments share the pump's original record deadline and
    per-read authority checks. No negotiation, compression, text, control
    commands or second record is accepted on this path. A browser close is
    transport loss, never authority to send native input or claim detach.
    """
    message = bytearray()
    for index in range(_FRAGMENT_LIMIT):
        kind, length = read(2)
        if kind & 0x7F != (2 if index == 0 else 0) or not length & 128:
            raise TerminalBrowserError()
        length &= 127
        if length == 126:
            length = struct.unpack("!H", read(2))[0]
            if length < 126:
                raise TerminalBrowserError()
        elif length == 127:
            length = struct.unpack("!Q", read(8))[0]
            if length < 65536:
                raise TerminalBrowserError()
        if not 0 < length <= commands.MAX_COMMAND_BYTES - len(message):
            raise TerminalBrowserError()
        mask = read(4)
        message.extend(
            value ^ mask[offset & 3] for offset, value in enumerate(read(length))
        )
        if kind & 128:
            break
    else:
        raise TerminalBrowserError()
    if len(message) < commands.COMMAND_HEADER_BYTES or len(
        message
    ) != commands.command_size(bytes(message[: commands.COMMAND_HEADER_BYTES])):
        raise TerminalBrowserError()
    return bytes(message)

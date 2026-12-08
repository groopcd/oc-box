"""Fixed private socket records for the installed Xorg click broker."""

from contextlib import ExitStack
from dataclasses import dataclass
import os
import select
import socket
from struct import Struct
from time import monotonic_ns

from . import xorg_click_loader as loader
from .x11_delivery import Target, _require
from .xorg_click_supervisor import ClickScope


_CATEGORY = "xorg-click-broker-unverified"
_CHALLENGE, _PLACE, _LOAN, _DONE, _RETIRED = (
    b"XBC1",
    b"XBP1",
    b"XBL1",
    b"XBD1",
    b"XBR1",
)
_AUTH = Struct("!32sBB16sQ")
_PLACEMENT = Struct("!6I4H3H")
_RECTS = Struct("!hhHHhhHH")
_PLACEMENT_EXPIRY = Struct("!Q")
_SIZE = 4 + _AUTH.size + _PLACEMENT.size + _RECTS.size + _PLACEMENT_EXPIRY.size
_FDS = (Struct("=i"), Struct("=2i"))


@dataclass(frozen=True, repr=False, slots=True)
class Placement:
    scope: ClickScope
    document_rect: tuple
    viewport: tuple

    @classmethod
    def from_bound(cls, bound):
        scope = bound.scope
        _, document, viewport, _ = bound._measured
        return cls(scope, document, viewport)

    def encode(self):
        scope = self.scope
        target = scope.target
        return _PLACEMENT.pack(
            target.resource_base,
            target.window,
            target.root,
            scope.resource_mask,
            scope.server_pid,
            target.pid,
            target.root_x,
            target.root_y,
            *scope.event_point,
            scope.xi_opcode,
            *scope.devices,
        ) + _RECTS.pack(*self.document_rect, *self.viewport)

    @classmethod
    def decode(cls, raw, *, browser, role, session, display):
        _require(len(raw) == _PLACEMENT.size + _RECTS.size, _CATEGORY)
        base, window, root, mask, server, pid, x, y, wx, wy, xi, master, source = (
            _PLACEMENT.unpack_from(raw)
        )
        scope = ClickScope(
            browser,
            role,
            session,
            display,
            server,
            Target(pid, base, window, root, x, y),
            mask,
            (wx, wy),
            xi,
            (master, source),
        )
        rects = _RECTS.unpack_from(raw, _PLACEMENT.size)
        document, viewport = rects[:4], rects[4:]
        _require(
            all(
                0 < width <= 32767
                and 0 < height <= 32767
                and left <= x < left + width
                and top <= y < top + height
                for left, top, width, height in (document, viewport)
            )
            and (wx, wy) == (x - viewport[0], y - viewport[1]),
            _CATEGORY,
        )
        return cls(scope, document, viewport)


def private_pair():
    """Both ends stay non-inheritable. Enable PASSCRED after checking custody."""
    return socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)


def check_wire(wire, root_pid):
    _require(
        type(wire) is socket.socket
        and wire.family == socket.AF_UNIX
        and wire.type == socket.SOCK_SEQPACKET
        and wire.getsockname() == wire.getpeername() == ""
        and not wire.get_inheritable()
        and wire.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, loader._CRED.size)
        == loader._CRED.pack(root_pid, 0, 0),
        _CATEGORY,
    )
    wire.setblocking(False)
    wire.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)


def send(wire, payload, descriptors=()):
    _require(0 < len(payload) <= _SIZE and len(descriptors) <= 2, _CATEGORY)
    controls = []
    if descriptors:
        controls.append(
            (
                socket.SOL_SOCKET,
                socket.SCM_RIGHTS,
                _FDS[len(descriptors) - 1].pack(*descriptors),
            )
        )
    _require(
        wire.sendmsg([payload], controls, socket.MSG_NOSIGNAL) == len(payload),
        _CATEGORY,
    )


def receive(wire, expected, *, rights=0, own=None):
    try:
        raw, controls, flags, _ = wire.recvmsg(
            _SIZE + 1,
            socket.CMSG_SPACE(loader._CRED.size) + socket.CMSG_SPACE(_FDS[1].size),
            socket.MSG_DONTWAIT | socket.MSG_CMSG_CLOEXEC,
        )
    except BlockingIOError:
        return None, ()
    with ExitStack() as held:
        credentials, descriptors, valid = [], [], True
        single = _FDS[0]
        for level, kind, value in controls:
            if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                end = len(value) // single.size * single.size
                valid &= end == len(value)
                for (fd,) in single.iter_unpack(value[:end]):
                    held.callback(os.close, fd)
                    descriptors.append(fd)
            elif (level, kind) == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS):
                credentials.append(value)
            else:
                valid = False
        _require(
            valid
            and len(raw) <= _SIZE
            and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC),
            _CATEGORY,
        )
        if not (raw or controls):
            return b"", ()
        _require(
            raw
            and credentials == [loader._CRED.pack(*expected)]
            and len(descriptors) == rights,
            _CATEGORY,
        )
        if descriptors:
            _require(own is not None, _CATEGORY)
            own.enter_context(held.pop_all())
        return raw, tuple(descriptors)


def expect(wire, expected, deadline, *, liveness, rights=0, own=None):
    while True:
        events = loader._wait(wire, deadline, liveness)
        _require(
            all(
                fd == wire.fileno() and not mask & (select.POLLERR | select.POLLNVAL)
                for fd, mask in events
            )
            and monotonic_ns() < deadline,
            _CATEGORY,
        )
        payload = receive(wire, expected, rights=rights, own=own)
        if payload[0] is not None:
            return payload


def live_pidfds(incoming, original, pid):
    loader._live_pidfd(original, pid)
    loader._live_pidfd(incoming, pid)
    _require(os.path.samestat(os.fstat(incoming), os.fstat(original)), _CATEGORY)
    loader._live_pidfd(original, pid)

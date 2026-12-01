"""Fixture-only XTEST actor for the existing first-party Chat Send control.

The caller owns disposable-guest admission and the explicit Send approval.
The pointer must already be on the approved control. XTEST routes through
the current seat, so the final samples and dispatch are not atomic. A normal
return is X server request completion, not delivered events or a Send receipt.
"""

from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import re
from struct import pack, unpack_from
from time import monotonic
from weakref import WeakSet

from . import stock_browser, stock_window, x11_collect as x11, x11_delivery as delivery


_ACTIVE = WeakSet()
_CORE_BUTTONS = (1 << 2) | (1 << 3)


class ClickUnconfirmed(RuntimeError):
    """A dispatch may have taken effect. Never retry this action."""


def _xtest_version(wire, opcode, deadline):
    request = pack("<BBHBxH", opcode, 0, 2, 2, 2)
    reply = wire.exchange(request, deadline).reply
    delivery._require(
        len(reply) == 32 and (reply[1], unpack_from("<H", reply, 8)[0]) == (2, 2),
        "x11-xtest-version-unverified",
    )


def _primary_mapping(wire, deadline):
    reply = wire.exchange(b"\x75\x00\x01\x00", deadline).reply  # GetPointerMapping
    count = reply[1]
    delivery._require(
        count > 0
        and len(reply) == 32 + ((count + 3) & ~3)
        and reply[32] == 1
        and reply[32 : 32 + count].count(1) == 1,
        "x11-primary-button-mapping-unverified",
    )


def _core_window(wire, target, deadline):
    request = pack("<BBHI", 3, 0, 2, target.window)  # GetWindowAttributes
    reply = wire.exchange(request, deadline).reply
    delivery._require(
        len(reply) == 44
        and unpack_from("<H", reply, 12)[0] == 1  # InputOutput
        and reply[26] == 2  # Viewable
        and (unpack_from("<I", reply, 32)[0] & _CORE_BUTTONS) == _CORE_BUTTONS,
        "x11-core-button-target-unverified",
    )
    # allEventMasks shows core selection on the window, not which client will
    # receive an event. The separate RECORD verifier still refuses XI2.


def _hit(binding, control, target, deadline, *, path=None, enabled):
    """Check the exact Chat button hit without invoking accessible actions."""
    category = "x11-chat-send-hit-unverified"
    anchors = binding._anchors
    delivery._require(
        (control.socket_path, control.bus_id, control.document)
        == (binding._bus[0], anchors.bus_id, anchors.document),
        category,
    )
    with binding._pinned_read(deadline=deadline) as read:
        delivery._require(read.bus_id() == anchors.bus_id, category)
        if enabled:
            current = stock_window._chat_send_path(read, anchors.document)
            delivery._require(
                current[-1] == control.button and (path is None or current == path),
                category,
            )
            path = current
        else:
            # A real Send can disable the same button. Require its same shown
            # ancestry and hit, without requiring that it can be clicked again.
            parent = anchors.document
            for node in path:
                delivery._require(
                    node in read.children(parent) and stock_window._shown(read, node),
                    category,
                )
                parent = node
            button = control.button
            markup = read.markup(button)
            delivery._require(
                read.role(button) == "push button"
                and read.name(button) == "Send"
                and markup.get("tag") == "button"
                and markup.get("class") == "send",
                category,
            )
        hit = read._query(
            "call",
            anchors.document,
            "org.a11y.atspi.Component",
            "GetAccessibleAtPoint",
            b"(so)",
            "iiu",
            str(target.root_x),
            str(target.root_y),
            "0",
        )
        expected = f'"{control.button[0]}" "{control.button[1]}"'.encode("ascii")
        delivery._require(hit == expected, category)
    binding.recheck(deadline=deadline)
    return path


def _press_release(wire, opcode, deadline):
    # XTEST 2.2 FakeInput (36 bytes each): CurrentTime, core device, and no
    # destination window, delay, or pointer motion. Send both events and the
    # ordered error-checking round trip in one bounded write.
    press = pack("<BBHBB30x", opcode, 2, 9, 4, 1)
    release = pack("<BBHBB30x", opcode, 2, 9, 5, 1)
    wire._send(press + release + x11._FOCUS, deadline)
    wire.sequence = (wire.sequence + 3) & 0xFFFF
    reply = wire.reply(wire.sequence, deadline)
    delivery._require(
        len(reply) == 32 and reply[1] <= 2, "x11-xtest-barrier-unverified"
    )


@contextmanager
def arm_chat_send(browser, binding, control, *, session, window, point, deadline):
    """Prepare a scoped, one-use ``dispatch()``; leaving the context closes it.

    The sealed driver must have the exact enrolled StockBrowser binding and
    its ``acquire_send_control()`` result. No pointer placement, refocus,
    keyboard entry, navigation or invitation handling is provided. For a live
    acceptance case, call ``dispatch()`` within the independently armed
    ``collect_click()`` with the same browser, binding, session, XID and point.
    An error or interruption after writing leaves the action uncertain.
    """
    now = monotonic()
    delivery._require(
        type(browser) is stock_browser.StockBrowser
        and type(binding) is stock_window._WindowBinding
        and type(control) is stock_window.SendControl
        and browser._binding
        and browser._navigation_started
        and browser not in _ACTIVE
        and type(window) is int
        and 0 < window <= delivery._CARD32
        and type(point) is tuple
        and len(point) == 2
        and all(type(n) is int and 0 <= n <= 32767 for n in point)
        and type(deadline) in (float, int)
        and now < deadline < float("inf"),
        "x11-xtest-admission-unverified",
    )
    deadline = min(deadline, now + x11._MAX_SECONDS)
    spent = attempted = False
    _ACTIVE.add(browser)
    try:
        env = stock_browser._environment(browser._home, browser._desktop)
        display, auth = env.get("DISPLAY"), env.get("XAUTHORITY")
        delivery._require(
            env.get("XDG_SESSION_TYPE") == "x11"
            and "WAYLAND_DISPLAY" not in env
            and isinstance(display, str)
            and re.fullmatch(r":(?:0|[1-9][0-9]{0,2})", display)
            and auth is not None,
            "x11-xtest-desktop-unverified",
        )
        pid = browser.check_current()
        seat = x11._login_session(session, display, deadline)
        with ExitStack() as files:
            display_number = display[1:]
            socket_path = x11._X_SOCKETS / ("X" + display_number)
            raw = x11._connect(files, socket_path, deadline)
            server = x11._Server(files, socket_path, raw)

            def same_session(bound):
                x11._remaining(bound)
                delivery._require(
                    x11._login_session(
                        session, display, bound, server_pid=server.peer[0]
                    )
                    == seat,
                    "x11-xtest-seat-changed",
                )
                server.current()

            same_session(deadline)
            cookie, authority = x11._authority(files, Path(auth), display_number)
            wire = x11._Wire(raw, cookie, deadline)
            del cookie
            delivery._require(wire.root != window, "x11-xtest-recipient-unverified")
            xres, record = x11._versions(wire, deadline)
            xtest = x11._extension(wire, b"XTEST", deadline)
            delivery._require(
                xtest not in (xres, record), "x11-xtest-opcode-unverified"
            )
            _xtest_version(wire, xtest, deadline)
            base = x11._recipient(wire, xres, window, pid, deadline)
            target = delivery.Target(pid, base, window, wire.root, *point)
            auth_path, fd, stamp = authority

            def sample(bound, *, expected=None, enabled):
                same_session(bound)
                delivery._require(
                    x11._stamp(auth_path)
                    == stock_window._file_stamp(os.fstat(fd))
                    == stamp,
                    "x11-xtest-authority-changed",
                )
                rect = x11._browser_point(browser, binding, target, bound)
                path = _hit(
                    binding,
                    control,
                    target,
                    bound,
                    path=None if expected is None else expected[1],
                    enabled=enabled,
                )
                delivery._require(
                    expected is None or (rect, path) == expected,
                    "x11-xtest-target-changed",
                )
                delivery._require(
                    x11._recipient(wire, xres, window, pid, bound) == base,
                    "x11-xtest-recipient-changed",
                )
                _core_window(wire, target, bound)
                _primary_mapping(wire, bound)
                x11._covers_document(wire, target, rect, bound)
                x11._pointer(wire, target, bound)
                server.current()
                wire.quiet(bound)
                return rect, path

            initial = sample(deadline, enabled=True)

            def dispatch():
                nonlocal spent, attempted
                delivery._require(not spent, "x11-xtest-action-unavailable")
                spent = True
                bound = min(deadline, monotonic() + x11._WIRE_SECONDS)
                try:
                    sample(bound, expected=initial, enabled=True)
                    x11._remaining(bound)
                except (
                    OSError,
                    stock_browser.BrowserUnverified,
                    stock_window.WindowUnverified,
                ):
                    raise delivery.DeliveryUnverified(
                        "x11-xtest-target-unverified"
                    ) from None
                attempted = True
                try:
                    _press_release(wire, xtest, bound)
                    sample(bound, expected=initial, enabled=False)
                except (
                    OSError,
                    delivery.DeliveryUnverified,
                    stock_browser.BrowserUnverified,
                    stock_window.WindowUnverified,
                ):
                    raise ClickUnconfirmed("x11-xtest-click-unconfirmed") from None

            yield dispatch
    except (OSError, stock_browser.BrowserUnverified, stock_window.WindowUnverified):
        if attempted:
            raise ClickUnconfirmed("x11-xtest-click-unconfirmed") from None
        raise delivery.DeliveryUnverified("x11-xtest-transport-unverified") from None
    finally:
        spent = True
        _ACTIVE.remove(browser)

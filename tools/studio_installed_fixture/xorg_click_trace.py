"""Fixture-only XI2 route proof for one exact signed stock Xorg executable.

The existing disposable-guest exercise owns the local Xorg session and XRes,
browser/AT-SPI, source-device and XTEST authorization checks. It supplies a
trusted private trace role that loads the sibling BPF program; this module
does not launch that role, open perf, or dispatch input. A receipt means the
checked events reached the exact Xorg WriteToClient callsite for the scoped
recipient. It does not identify the issuer of an XTEST request or prove a
socket write, browser event, accessible action, DOM target or native work.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
import os
from secrets import token_bytes
import socket
from struct import Struct, pack, unpack_from
from time import monotonic_ns

from . import stock_window, x11_collect as collect, x11_delivery as delivery
from .x11_delivery import _require, _uint


# Debian stable AMD64 xserver-xorg-core 2:21.1.16-1.3+deb13u4 and the matching
# signed dbgsym. This is a private-layout fence, not a release-number check.
BUILD_ID = bytes.fromhex("e858b9a34d43fe9c19eae19231b2f40b7714af5f")
ELF_SHA256 = "f27e5a6a276b15877bf3ad67fd8ed30b745bc5bf0be646cd06b1f9006b540dd7"
WRITE_EVENTS_OFFSET = 0x70C70
WRITE_TO_CLIENT_OFFSET = 0x1E1700
PROBE_OFFSET = WRITE_EVENTS_OFFSET + 0x28D
_CALL = b"\xe8" + pack("<i", WRITE_TO_CLIENT_OFFSET - (PROBE_OFFSET + 5))
_BUILD_NOTE = pack("<III4s", 4, len(BUILD_ID), 3, b"GNU\0") + BUILD_ID
_CONFIG = Struct("<Q16sIIIIIiiiiIII")
_RESULT = Struct("<16sIIII")
_EVENT = Struct("<QIIIIiiiiHHHH")
SNAPSHOT_SIZE = _RESULT.size + _EVENT.size * 2
_NS = 1_000_000_000
_MAX_SECONDS = 15


def _stock_elf(executable_fd):
    """Read the content behind the already pinned x11_collect executable fd."""
    category = "xorg-trace-stock-elf-unverified"
    _require(os.uname().machine == "x86_64", category)
    with open(f"/proc/self/fd/{executable_fd}", "rb") as elf:
        before = os.fstat(elf.fileno())
        stamp = stock_window._file_stamp(before)
        _require(
            stock_window._file_stamp(os.fstat(executable_fd)) == stamp
            and PROBE_OFFSET + len(_CALL) < before.st_size <= 4 * 1024 * 1024,
            category,
        )
        data = elf.read(before.st_size + 1)
        _require(
            len(data) == before.st_size
            and data.startswith(b"\x7fELF\x02\x01\x01")
            and data[0x370 : 0x370 + len(_BUILD_NOTE)] == _BUILD_NOTE
            and data[PROBE_OFFSET : PROBE_OFFSET + len(_CALL)] == _CALL
            and sha256(data).hexdigest() == ELF_SHA256
            and stock_window._file_stamp(os.fstat(elf.fileno())) == stamp,
            category,
        )


@dataclass(frozen=True, repr=False, slots=True)
class ProbePlan:
    """One plan for a trusted disposable-guest trace role, not a command line.

    In the initial guest PID namespace, check the same pinned ELF and task
    lifetime. Use one initially disabled perf uprobe at PROBE_OFFSET on the
    exact server_pid, cpu=-1, no inheritance or sampling stream. Use fresh
    private map FDs; seed key 0 of click_plan with config, freeze it, read
    back an all-zero click_result, install the program, then enable.
    """

    server_pid: int
    executable_fd: int  # Borrowed, only while the caller still owns _Server.
    config: bytes  # Exactly one struct click_config in the sibling header.
    original_pidfd: int = -1  # Borrowed from the same X connection's _Server.


@dataclass(frozen=True, repr=False, slots=True)
class RoutedClick:
    """Normalized output-boundary evidence; caller keeps native roles separate."""

    target: delivery.Target
    event_point: tuple[int, int]
    device: int
    source: int
    press_server_time: int
    release_server_time: int


def _validate_target(target, resource_mask, device, source):
    _require(
        type(target) is delivery.Target
        and _uint(target.pid, 0x7FFFFFFF)
        and target.pid > 0
        and all(
            _uint(xid, 0x1FFFFFFF) and xid > 3
            for xid in (target.window, target.root, target.resource_base)
        )
        and target.window != target.root
        and all(_uint(n, 32767) for n in (target.root_x, target.root_y))
        and _uint(resource_mask, 0x0FFFFFFF)
        and resource_mask > 0
        and (resource_mask & (resource_mask + 1)) == 0
        and (target.window & ~resource_mask) == target.resource_base
        and all(
            _uint(identifier, 0xFFFF) and identifier > 1
            for identifier in (device, source)
        )
        and device != source,
        "xorg-trace-target-unverified",
    )


def _sample_recipient(control, target, xres_opcode, deadline):
    _require(
        control.root == target.root
        and collect._recipient(
            control,
            xres_opcode,
            target.window,
            target.pid,
            deadline,
            expected_mask=control.mask,
        )
        == target.resource_base,
        "xorg-trace-recipient-unverified",
    )
    collect._pointer(control, target, deadline)
    request = pack("<BBHI", 3, 0, 2, target.window)
    attributes = control.exchange(request, deadline).reply
    _require(
        len(attributes) == 44
        and unpack_from("<H", attributes, 12) == (1,)
        and attributes[26] == 2,
        "xorg-trace-window-unverified",
    )
    request = pack(
        "<BBHIIhh", 40, 0, 4, target.root, target.window, target.root_x, target.root_y
    )
    reply = control.exchange(request, deadline).reply
    _require(len(reply) == 32 and reply[1] == 1, "xorg-trace-window-point-unverified")
    child, x, y = unpack_from("<Ihh", reply, 8)
    _require(child == 0 and x >= 0 and y >= 0, "xorg-trace-window-point-unverified")
    control.quiet(deadline)
    return x, y


def _query_devices(control, xi_opcode, selector, limit, deadline):
    category = "xorg-trace-device-unverified"
    request = pack("<BBHH2x", xi_opcode, 48, 2, selector)
    if selector == 0:  # XIAllDevices can include several large key-class records.
        reply = control.exchange(
            request, deadline, maximum=collect._MAX_DEVICE_REPLY
        ).reply
    else:
        reply = control.exchange(request, deadline).reply
    _require(
        44 <= len(reply) <= collect._MAX_DEVICE_REPLY
        and reply[:2] == b"\x01\x30"
        and 32 + 4 * unpack_from("<I", reply, 4)[0] == len(reply),
        category,
    )
    (count,) = unpack_from("<H", reply, 8)
    _require(0 < count <= limit, category)
    rows = {}
    offset = 32
    for _ in range(count):
        _require(offset + 12 <= len(reply), category)
        ident, role, attachment, classes, size, enabled = unpack_from(
            "<HHHHHB", reply, offset
        )
        offset += 12
        padded = (size + 3) & ~3
        _require(
            ident > 1
            and ident not in rows
            and 1 <= role <= 5
            and enabled in (0, 1)
            and classes <= 64
            and 0 < size <= 255
            and offset + padded <= len(reply),
            category,
        )
        rows[ident] = (
            role,
            attachment,
            enabled,
            classes,
            reply[offset : offset + size],
        )
        offset += padded
        for _ in range(classes):
            _require(offset + 8 <= len(reply), category)
            length = 4 * unpack_from("<H", reply, offset + 2)[0]
            _require(8 <= length <= len(reply) - offset, category)
            offset += length
    _require(offset == len(reply), category)
    return rows


def _device_attachment(control, xi_opcode, device, use, name, deadline):
    category = "xorg-trace-device-unverified"
    rows = _query_devices(control, xi_opcode, device, 1, deadline)
    _require(device in rows, category)
    role, attachment, enabled, classes, actual_name = rows[device]
    _require(
        (role, enabled, actual_name) == (use, 1, name)
        and classes > 0
        and 1 < attachment != device,
        category,
    )
    return attachment


def _check_devices(control, xi_opcode, device, source, deadline):
    paired_keyboard = _device_attachment(
        control, xi_opcode, device, 1, b"Virtual core pointer", deadline
    )
    attached_master = _device_attachment(
        control, xi_opcode, source, 3, b"Virtual core XTEST pointer", deadline
    )
    _require(
        paired_keyboard != source and attached_master == device,
        "xorg-trace-device-unverified",
    )


class ClickObservation:
    """One trusted caller span around its independently authorized dispatch."""

    def __init__(self, expires_ns):
        self._expires_ns = expires_ns
        self._start = self._end = None
        self._closed = False
        self._receipt = None

    @contextmanager
    def dispatch_window(self):
        """Bracket only the fixture's single approved XTEST action and barrier."""
        now = monotonic_ns()
        _require(
            not self._closed and self._start is None and now < self._expires_ns,
            "xorg-trace-dispatch-unavailable",
        )
        self._start = now
        yield
        self._end = monotonic_ns()

    @property
    def receipt(self):
        _require(self._receipt is not None, "xorg-trace-delivery-incomplete")
        return self._receipt


def _consume(snapshot, nonce, target, point, device, source, start, end):
    """Decode the single fixed, post-detach map value from the trusted role."""
    _require(
        type(snapshot) is bytes
        and len(snapshot) == SNAPSHOT_SIZE
        and _RESULT.unpack_from(snapshot) == (nonce, 2, 0, 0, 2),
        "xorg-trace-count-or-loss-unverified",
    )
    times, sequences = [], []
    previous_ns = start
    expected_coordinates = tuple(
        value << 16 for value in (target.root_x, target.root_y, *point)
    )
    for offset, kind in enumerate((4, 5)):
        (
            observed_ns,
            ordinal,
            server_time,
            xid,
            root,
            root_x,
            root_y,
            event_x,
            event_y,
            sequence,
            event_device,
            event_source,
            event_kind,
        ) = _EVENT.unpack_from(snapshot, _RESULT.size + offset * _EVENT.size)
        _require(
            previous_ns <= observed_ns <= end
            and (ordinal, event_kind) == (offset + 1, kind)
            and (xid, root) == (target.window, target.root)
            and (root_x, root_y, event_x, event_y) == expected_coordinates
            and (event_device, event_source) == (device, source),
            "xorg-trace-click-unverified",
        )
        times.append(server_time)
        sequences.append(sequence)
        previous_ns = observed_ns
    _require(
        ((times[1] - times[0]) & 0xFFFFFFFF) <= 1000
        and ((sequences[1] - sequences[0]) & 0xFFFF) < 0x8000,
        "xorg-trace-order-unverified",
    )
    return RoutedClick(target, point, device, source, *times)


@contextmanager
def collect_output_click(
    server,
    control,
    target,
    *,
    xres_opcode,
    device,
    source,
    arm_probe,
    deadline,
    allow_window_transition=False,
):
    """Arm one optional XI2 output witness on a separately admitted Xorg seat.

    Keep the existing browser, document, XID lifetime, role and dispatch
    guards in the exercise; matching samples do not exclude an away-and-back
    change. ``device`` and ``source`` are the independently selected XI2
    master pointer and its XTEST slave on this server. Check their native
    device relationships before and after the action. The strict profile
    requires an integral XI2 point. ``arm_probe(plan)``
    is the trace role's context manager, returning a callable only once
    positively armed. On all exits, that context must disable and close the
    exact perf attachment. On normal exit it takes one 128-byte map snapshot
    after detach, closes every probe/map/program fd, and retires its private
    channel; then the callable returns that single snapshot, or refuses.
    A failed or unsupported trace never authorizes an input fallback or retry.
    """
    now = monotonic_ns() / _NS
    _require(
        type(server) is collect._Server
        and type(control) is collect._Wire
        and control._socket.family == socket.AF_UNIX
        and type(deadline) in (float, int)
        and now < deadline < float("inf")
        and _uint(xres_opcode, 255)
        and xres_opcode >= 128,
        "xorg-trace-admission-unverified",
    )
    deadline = min(deadline, now + _MAX_SECONDS)
    expires_ns = int(deadline * _NS)
    observation = ClickObservation(expires_ns)
    _validate_target(target, control.mask, device, source)
    try:
        server.current()
        _require(
            collect._peer(control._socket) == server.peer,
            "xorg-trace-server-unverified",
        )
        _stock_elf(server.exe)
        xi_opcode = collect._extension(control, b"XInputExtension", deadline)
        _require(xi_opcode != xres_opcode, "xorg-trace-xi2-unverified")
        xi_version = control.exchange(
            pack("<BBHHH", xi_opcode, 47, 2, 2, 0), deadline
        ).reply
        _require(
            len(xi_version) == 32 and unpack_from("<HH", xi_version, 8) == (2, 0),
            "xorg-trace-xi2-unverified",
        )
        _check_devices(control, xi_opcode, device, source, deadline)
        point = _sample_recipient(control, target, xres_opcode, deadline)
        nonce = token_bytes(16)
        config = _CONFIG.pack(
            expires_ns,
            nonce,
            server.peer[0],
            target.resource_base,
            target.resource_base >> control.mask.bit_length(),
            target.window,
            target.root,
            *(value << 16 for value in (target.root_x, target.root_y, *point)),
            xi_opcode,
            device,
            source,
        )
        server.current()
        collect._remaining(deadline)
        plan = ProbePlan(server.peer[0], server.exe, config, server.pidfd)
        with arm_probe(plan) as take_snapshot:
            server.current()
            _require(
                _sample_recipient(control, target, xres_opcode, deadline) == point,
                "xorg-trace-recipient-changed",
            )
            _check_devices(control, xi_opcode, device, source, deadline)
            yield observation
            _require(
                observation._end is not None
                and observation._start <= observation._end < expires_ns
                and observation._end - observation._start <= _NS,
                "xorg-trace-dispatch-unverified",
            )
            if allow_window_transition:
                try:
                    _require(
                        _sample_recipient(control, target, xres_opcode, deadline)
                        == point,
                        "xorg-trace-recipient-changed",
                    )
                except delivery.DeliveryUnverified:
                    control.quiet(deadline)
            else:
                _require(
                    _sample_recipient(control, target, xres_opcode, deadline) == point,
                    "xorg-trace-recipient-changed",
                )
            _check_devices(control, xi_opcode, device, source, deadline)
        snapshot = take_snapshot()
        server.current()
        collect._remaining(deadline)
        observation._receipt = _consume(
            snapshot,
            nonce,
            target,
            point,
            device,
            source,
            observation._start,
            observation._end,
        )
    except OSError:
        raise delivery.DeliveryUnverified("xorg-trace-transport-unverified") from None
    finally:
        observation._closed = True

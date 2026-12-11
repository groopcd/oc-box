"""Fixture-only raw delivery collector for an admitted disposable Xorg desktop.

The caller owns disposable-guest admission and the independently reviewed
GUI actor and target. This module never moves the pointer, invokes an action,
or navigates. A receipt proves core X11 delivery, not who caused it, the DOM
target, browser trust, native work, or transcript content.
"""

from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
import select
import socket
import stat
from struct import pack, unpack_from
from time import monotonic
from weakref import WeakSet

from . import stock_browser, stock_window, x11_delivery as delivery
from .x11_delivery import _require


_SYSTEM_BUS = Path("/run/dbus/system_bus_socket")
_X_SOCKETS = Path("/tmp/.X11-unix")
_XORG = (Path("/usr/lib/xorg/Xorg"), Path("/usr/libexec/Xorg"))
_GDM_XSESSION = Path("/usr/libexec/gdm-x-session")
_GDM_XSESSION_SHA256 = (
    "6b4814b786762d4311072924ea65098bc07d4b62145d242924bf59fd1fcafc68"
)
_LOGIN = "org.freedesktop.login1"
_MANAGER = "/org/freedesktop/login1"
_AUTH = b"MIT-MAGIC-COOKIE-1"
_FOCUS = b"\x2b\x00\x01\x00"  # GetInputFocus. Also an ordered round trip.
_MAX_SETUP = 64 * 1024
_MAX_DEVICE_REPLY = 8192
_MAX_AUTH = 4096
_MAX_SECONDS = 20
_WIRE_SECONDS = 5
_ACTIVE = WeakSet()


def _remaining(deadline):
    remaining = deadline - monotonic()
    _require(remaining > 0, "x11-deadline")
    return remaining


def _stamp(path):
    return stock_window._file_stamp(path.lstat())


def _xtest_version(wire, opcode, deadline):
    request = pack("<BBHBxH", opcode, 0, 2, 2, 2)
    reply = wire.exchange(request, deadline).reply
    _require(
        len(reply) == 32 and (reply[1], unpack_from("<H", reply, 8)[0]) == (2, 2),
        "x11-xtest-version-unverified",
    )


def _primary_mapping(wire, deadline):
    reply = wire.exchange(b"\x75\x00\x01\x00", deadline).reply  # GetPointerMapping
    count = reply[1]
    _require(
        count > 0
        and len(reply) == 32 + ((count + 3) & ~3)
        and reply[32] == 1
        and reply[32 : 32 + count].count(1) == 1,
        "x11-primary-button-mapping-unverified",
    )


def _login_session(session, display, deadline, *, server_pid=None, seat_uid=None):
    """Read an existing active, local seat0 session without bus activation."""
    category = "x11-local-session-unverified"
    _require(
        type(session) is str and re.fullmatch(r"[A-Za-z0-9]{1,32}", session),
        category,
    )
    initial = _SYSTEM_BUS.lstat()
    _require(
        stat.S_ISSOCK(initial.st_mode)
        and initial.st_uid == 0
        and _SYSTEM_BUS.resolve(strict=True) == _SYSTEM_BUS,
        category,
    )
    stock_window._safe_system_file(stock_window._BUSCTL)
    command = [
        stock_window._BUSCTL,
        f"--address=unix:path={_SYSTEM_BUS}",
        "--auto-start=no",
        "--no-pager",
        "--timeout=600ms",
    ]

    def read(*args):
        return stock_window._output(
            [*command, *args], min(deadline, monotonic() + 0.60)
        )

    ref = read(
        "call", _LOGIN, _MANAGER, _LOGIN + ".Manager", "GetSession", "s", session
    )
    match = re.fullmatch(
        rb'o "(/org/freedesktop/login1/session/[A-Za-z0-9_]{1,98})"', ref
    )
    _require(match is not None, category)
    path = match[1].decode("ascii")
    if server_pid is not None:
        owner = read(
            "call",
            _LOGIN,
            _MANAGER,
            _LOGIN + ".Manager",
            "GetSessionByPID",
            "u",
            str(server_pid),
        )
        _require(owner == ref, category)
    uid = os.getuid()
    if seat_uid is not None:
        _require(
            uid == 0 and type(seat_uid) is int and 0 < seat_uid < 0xFFFFFFFF, category
        )
        uid = seat_uid
    properties = {
        "User": f'(uo) {uid} "{_MANAGER}/user/_{uid}"'.encode("ascii"),
        "Remote": b"b false",
        "Active": b"b true",
        "Type": b's "x11"',
        "Class": b's "user"',
        "Seat": f'(so) "seat0" "{_MANAGER}/seat/seat0"'.encode("ascii"),
        "Display": f's "{display}"'.encode("ascii"),
    }

    def property_(name):
        return read("get-property", _LOGIN, path, _LOGIN + ".Session", name)

    for name, value in properties.items():
        if name == "Display":
            _require(property_(name) in (value, b's ""'), category)
        else:
            _require(property_(name) == value, category)
    vt = property_("VTNr")
    _require(
        re.fullmatch(rb"u (?:[1-9]|[1-5][0-9]|6[0-3])", vt)
        and _stamp(_SYSTEM_BUS) == stock_window._file_stamp(initial),
        category,
    )
    return path, vt, stock_window._file_stamp(initial)


def _authority_records(data):
    category = "x11-authority-unverified"
    offset = 0
    while offset < len(data):
        _require(len(data) - offset >= 2, category)
        family = unpack_from(">H", data, offset)[0]
        offset += 2
        fields = []
        for _ in range(4):
            _require(len(data) - offset >= 2, category)
            size = unpack_from(">H", data, offset)[0]
            offset += 2
            _require(size <= len(data) - offset, category)
            fields.append(data[offset : offset + size])
            offset += size
        yield family, *fields


def _cookie(data, host, display):
    """Read only one exact FamilyLocal Xauthority cookie; never use Wild."""
    category = "x11-authority-unverified"
    candidates = []
    for family, address, number, scheme, secret in _authority_records(data):
        if scheme == _AUTH and number in (b"", display):
            _require(family != 65535, category)
            if family == 256 and address == host and number == display:
                _require(len(secret) == 16 and not candidates, category)
                candidates.append(secret)
    _require(len(candidates) == 1, category)
    return candidates[0]


def _gdm_cookie(data, host):
    """Stock GDM writes its local cookie before Xorg allocates the display."""
    records = tuple(_authority_records(data))
    category = "x11-authority-unverified"
    _require(len(records) == 2, category)
    local, duplicate = records
    _require(
        local[:4] == (256, host, b"", _AUTH)
        and len(local[4]) == 16
        and duplicate == (65535, *local[1:]),
        category,
    )
    return local[4]  # The redundant FamilyWild record is never selected.


def _bounded_proc(path):
    with path.open("rb") as stream:
        raw = stream.read(4097)
    _require(0 < len(raw) <= 4096, "x11-gdm-owner-unverified")
    return raw


def _gdm_parent(server):
    parents = re.findall(
        rb"^PPid:\t([1-9][0-9]{0,9})$", _bounded_proc(server.proc / "status"), re.M
    )
    _require(
        len(parents) == 1 and 1 < int(parents[0]) < 2**31, "x11-gdm-owner-unverified"
    )
    return int(parents[0])


def _pin_gdm_authority(files, server, path, vt, deadline):
    """Bind the unnumbered format to the signed local GDM-launched Xorg."""
    from . import xorg_click_trace

    category = "x11-gdm-owner-unverified"
    _require(re.fullmatch(rb"u (?:[1-9]|[1-5][0-9]|6[0-3])", vt), category)
    server.current()
    xorg_click_trace._stock_elf(server.exe)
    parent = _gdm_parent(server)
    proc = Path("/proc") / str(parent)
    pidfd = os.pidfd_open(parent)
    files.callback(os.close, pidfd)
    watch = select.poll()
    watch.register(pidfd, select.POLLIN)
    stock_window._safe_system_file(_GDM_XSESSION)
    binary = os.open(
        _GDM_XSESSION, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
    )
    files.callback(os.close, binary)
    before = os.fstat(binary)
    stamp = stock_window._file_stamp(before)
    _require(stat.S_ISREG(before.st_mode) and 4 <= before.st_size <= 1024**2, category)
    raw = os.read(binary, before.st_size + 1)
    _require(
        len(raw) == before.st_size
        and raw.startswith(b"\x7fELF")
        and sha256(raw).hexdigest() == _GDM_XSESSION_SHA256,
        category,
    )
    expected = (
        b"vt" + vt[2:],
        b"-displayfd",
        b"3",
        b"-auth",
        os.fsencode(path),
        b"-nolisten",
        b"tcp",
        b"-background",
        b"none",
        b"-noreset",
        b"-keeptty",
        b"-novtswitch",
        b"-verbose",
        b"3",
        b"",
    )

    def check(until):
        _remaining(until)
        server.current()
        argv = tuple(_bounded_proc(server.proc / "cmdline").split(b"\0"))
        _require(
            not watch.poll(0)
            and _gdm_parent(server) == parent
            and proc.stat().st_uid == server.peer[1]
            and (proc / "exe").readlink() == _GDM_XSESSION
            and _stamp(_GDM_XSESSION)
            == stock_window._file_stamp((proc / "exe").stat())
            == stock_window._file_stamp(os.fstat(binary))
            == stamp
            and argv[0] in (b"/usr/bin/Xorg", os.fsencode(server.executable))
            and argv[1:] == expected
            and not watch.poll(0),
            category,
        )
        server.current()
        _remaining(until)

    check(deadline)
    return check


def _authority(files, path, number, *, server, vt, deadline):
    category = "x11-authority-unverified"
    _require(stock_browser._private_member(path, stat.S_ISREG), category)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW)
    files.callback(os.close, fd)
    info = os.fstat(fd)
    identity = stock_window._file_stamp(info)
    _require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.getuid()
        and not info.st_mode & 0o7077
        and _stamp(path) == identity
        and info.st_nlink == 1
        and 0 < info.st_size <= _MAX_AUTH,
        category,
    )
    data = os.read(fd, _MAX_AUTH + 1)
    _require(
        len(data) == info.st_size
        and _stamp(path) == stock_window._file_stamp(os.fstat(fd)) == identity,
        category,
    )
    host = os.fsencode(socket.gethostname())
    gdm = None
    if path == Path(f"/run/user/{os.getuid()}/gdm/Xauthority"):
        gdm = _pin_gdm_authority(files, server, path, vt, deadline)
        secret = _gdm_cookie(data, host)
    else:
        secret = _cookie(data, host, number.encode("ascii"))
    authority = path, fd, identity, gdm
    _authority_current(authority, deadline)
    return secret, authority


def _authority_current(authority, deadline):
    path, fd, stamp, gdm = authority
    if gdm is not None:
        gdm(deadline)
    _require(
        _stamp(path) == stock_window._file_stamp(os.fstat(fd)) == stamp,
        "x11-authority-unverified",
    )


def _peer(connection):
    return unpack_from(
        "iII", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    )


class _Server:
    def __init__(self, files, path, connection):
        category = "x11-local-server-unverified"
        self.path, self.socket_stamp = path, _stamp(path)
        self.peer = _peer(connection)
        pid, uid, _ = self.peer
        _require(pid > 0 and uid == os.getuid() != 0, category)
        self.proc = Path("/proc") / str(pid)
        self.executable = (self.proc / "exe").readlink()
        _require(self.executable in _XORG, category)
        stock_window._safe_system_file(self.executable)
        self.exe = os.open(self.executable, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
        files.callback(os.close, self.exe)
        self.exe_stamp = stock_window._file_stamp(os.fstat(self.exe))
        self.pidfd = os.pidfd_open(pid)
        files.callback(os.close, self.pidfd)
        self.poll = select.poll()
        self.poll.register(self.pidfd, select.POLLIN)
        self.current()

    def current(self):
        _require(
            not self.poll.poll(0)
            and _stamp(self.path) == self.socket_stamp
            and self.proc.stat().st_uid == self.peer[1]
            and _stamp(self.executable)
            == stock_window._file_stamp((self.proc / "exe").stat())
            == stock_window._file_stamp(os.fstat(self.exe))
            == self.exe_stamp
            and not self.poll.poll(0),
            "x11-local-server-changed",
        )


def _connect(files, path, deadline):
    category = "x11-local-socket-unverified"
    directory = path.parent.lstat()
    info = path.lstat()
    _require(
        path.resolve(strict=True) == path
        and stat.S_ISDIR(directory.st_mode)
        and directory.st_uid == 0
        and (not directory.st_mode & 0o022 or directory.st_mode & stat.S_ISVTX)
        and stat.S_ISSOCK(info.st_mode)
        and info.st_uid == os.getuid(),
        category,
    )
    connection = files.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
    connection.settimeout(_remaining(deadline))
    connection.connect(str(path))
    _require(_stamp(path) == stock_window._file_stamp(info), category)
    return connection


def _setup(body):
    category = "x11-setup-unverified"
    _require(len(body) >= 32, category)
    base, mask = unpack_from("<II", body, 4)
    vendor_size, limit, screens, formats = unpack_from("<HHBB", body, 16)
    screen = 32 + ((vendor_size + 3) & ~3) + formats * 8
    _require(
        screens == 1
        and 0 < formats <= 32
        and screen + 40 <= len(body)
        and body[32 : 32 + vendor_size] == b"The X.Org Foundation"
        and limit >= 32
        and base > 3
        and mask > 0
        and not base & mask,
        category,
    )
    root = unpack_from("<I", body, screen)[0]
    root_depths = body[screen + 39]
    end = screen + 40
    for _ in range(root_depths):
        _require(end + 8 <= len(body), category)
        visuals = unpack_from("<H", body, end + 2)[0]
        end += 8 + visuals * 24
    _require(root > 0 and root_depths > 0 and end == len(body), category)
    return base, mask, root


class _Wire:
    """One private little-endian stream. Never skip or reconstruct a reply."""

    def __init__(self, connection, cookie, deadline):
        self._socket = connection
        self.sequence = 0
        setup = pack("<BBHHHHH", 0x6C, 0, 11, 0, len(_AUTH), len(cookie), 0)
        self._send(setup + _AUTH.ljust(20, b"\0") + cookie, deadline)
        status, _, major, minor, words = unpack_from("<BBHHH", self._read(8, deadline))
        _require(
            status == 1 and (major, minor) == (11, 0) and 32 <= words * 4 <= _MAX_SETUP,
            "x11-setup-unverified",
        )
        self.base, self.mask, self.root = _setup(self._read(words * 4, deadline))

    def _send(self, data, deadline):
        self._socket.settimeout(_remaining(deadline))
        self._socket.sendall(data)
        _remaining(deadline)

    def _read(self, size, deadline):
        data = bytearray()
        while len(data) < size:
            self._socket.settimeout(_remaining(deadline))
            part = self._socket.recv(size - len(data))
            _require(part, "x11-wire-eof")
            data.extend(part)
        _remaining(deadline)
        return bytes(data)

    def request(self, data, deadline):
        self._send(data, deadline)
        self.sequence = (self.sequence + 1) & 0xFFFF
        return self.sequence

    def reply(self, sequence, deadline, *, maximum=delivery._MAX_REPLY):
        head = self._read(delivery._HEADER, deadline)
        kind, _, observed, words = unpack_from("<BBHI", head)
        _require(
            kind == 1
            and observed == sequence
            and delivery._HEADER + words * 4 <= maximum <= _MAX_DEVICE_REPLY,
            "x11-wire-reply-unverified",
        )
        return head + self._read(words * 4, deadline)

    def exchange(self, data, deadline, *, maximum=delivery._MAX_REPLY):
        seq = self.request(data, deadline)
        return delivery.Exchange(data, seq, self.reply(seq, deadline, maximum=maximum))

    def quiet(self, deadline):
        _remaining(deadline)
        self._socket.setblocking(False)
        try:
            self._socket.recv(1, socket.MSG_PEEK)
        except BlockingIOError:
            return
        raise delivery.DeliveryUnverified("x11-wire-unexpected-data-or-eof")


def _extension(control, name, deadline):
    request = pack("<BBHH2x", 98, 0, 2 + (len(name) + 3) // 4, len(name))
    response = control.exchange(
        request + name.ljust((len(name) + 3) & ~3, b"\0"), deadline
    ).reply
    _require(
        len(response) == 32 and response[8] == 1 and 128 <= response[9],
        "x11-extension-unavailable",
    )
    return response[9]


def _versions(control, deadline):
    xres = _extension(control, b"X-Resource", deadline)
    record = _extension(control, b"RECORD", deadline)
    for request, version in (
        (pack("<BBHBB2x", xres, 0, 2, 1, 2), (1, 2)),
        (pack("<BBHHH", record, 0, 2, 1, 13), (1, 13)),
    ):
        reply = control.exchange(request, deadline).reply
        _require(
            len(reply) == 32 and unpack_from("<HH", reply, 8) == version,
            "x11-extension-version-unverified",
        )
    _require(xres != record, "x11-extension-opcode-unverified")
    return xres, record


def _recipient(control, xres, window, pid, deadline, *, expected_mask=None):
    """Prove the resource base before selecting any RECORD range."""
    category = "x11-recipient-unverified"
    clients = control.exchange(pack("<BBH", xres, 1, 1), deadline).reply
    count = unpack_from("<I", clients, 8)[0]
    _require(0 < count <= 128 and len(clients) == 32 + 8 * count, category)
    owners = [
        (base, mask)
        for offset in range(32, len(clients), 8)
        for base, mask in (unpack_from("<II", clients, offset),)
        if base == (window & ~mask)
    ]
    _require(len(owners) == 1, category)
    base, mask = owners[0]
    # 1, 2 and 3 are RECORD's Current/Future/AllClients selectors.
    _require(
        base > 3
        and mask > 0
        and not base & mask
        and (expected_mask is None or mask == expected_mask),
        category,
    )
    check = control.exchange(pack("<BBHIII", xres, 4, 4, 1, base, 2), deadline).reply
    _require(
        len(check) == 48
        and unpack_from("<I", check, 8) == (1,)
        and unpack_from("<IIII", check, 32) == (base, 2, 4, pid),
        category,
    )
    return base


def _focus(control, deadline):
    reply = control.exchange(_FOCUS, deadline).reply
    _require(len(reply) == 32 and reply[1] <= 2, "x11-focus-reply-unverified")
    return unpack_from("<I", reply, 8)[0]


def _client_toplevel(control, window, deadline):
    """Walk QueryTree upward while parent belongs to the same X11 client base."""
    mask = getattr(control, "mask", None)
    if type(mask) is not int or window <= 3 or window == control.root:
        return window
    client = window & ~mask
    current = window
    seen = {current}
    try:
        for _ in range(4):
            reply = control.exchange(pack("<BBHI", 15, 0, 2, current), deadline).reply
            if len(reply) < 32:
                break
            root, parent, _ = unpack_from("<IIH", reply, 8)
            if (
                root != control.root
                or parent <= 3
                or parent == control.root
                or parent in seen
                or (parent & ~mask) != client
            ):
                break
            seen.add(parent)
            current = parent
    except (delivery.DeliveryUnverified, OSError):
        pass
    return current


def _focus_matches(control, focus, window, deadline):
    """True when X11 InputFocus is window or shares the same client top-level window."""
    if window == control.root or focus <= 3:
        return False
    if focus == window:
        return True
    mask = getattr(control, "mask", None)
    if type(mask) is not int or (focus & ~mask) != (window & ~mask):
        return False
    return _client_toplevel(control, focus, deadline) == _client_toplevel(
        control, window, deadline
    )


def _pointer_leaf(control, root, point, deadline):
    """Follow only the reviewed pointer point down the one X11 root."""
    category = "x11-pointer-target-unverified"
    window = root
    seen = set()
    for _ in range(16):
        _require(window not in seen, category)
        seen.add(window)
        reply = control.exchange(pack("<BBHI", 38, 0, 2, window), deadline).reply
        _require(len(reply) == 32 and reply[1] == 1, category)
        actual_root, child, x, y, _, _, mask = unpack_from("<IIhhhhH", reply, 8)
        _require(
            (actual_root, (x, y), mask) == (root, point, 0),
            category,
        )
        if not child:
            return window
        window = child
    raise delivery.DeliveryUnverified(category)


def _pointer(control, target, deadline):
    """Require the exact pointer leaf and focus, with no modifiers or drag."""
    category = "x11-pointer-target-unverified"
    _require(
        _focus_matches(control, _focus(control, deadline), target.window, deadline),
        category,
    )
    leaf = _pointer_leaf(control, target.root, (target.root_x, target.root_y), deadline)
    _require(leaf == target.window, category)


def _covers_document(control, target, rect, deadline):
    """Return the root-relative recipient viewport covering the checked document."""
    category = "x11-document-window-unverified"
    geometry = control.exchange(pack("<BBHI", 14, 0, 2, target.window), deadline).reply
    _require(len(geometry) == 32 and geometry[1] > 0, category)
    root, _, _, width, height = unpack_from("<IhhHH", geometry, 8)
    request = pack("<BBHIIhh", 40, 0, 4, target.window, target.root, 0, 0)
    translated = control.exchange(request, deadline).reply
    _require(len(translated) == 32 and translated[1] == 1, category)
    x, y = unpack_from("<hh", translated, 12)
    left, top, doc_width, doc_height = rect
    _require(
        root == target.root
        and x <= left
        and left + doc_width <= x + width
        and y <= top
        and top + doc_height <= y + height,
        category,
    )
    return x, y, width, height


def _browser_point(browser, binding, target, deadline, *, document=None):
    """Check the child's original selected AX document and its screen extent."""
    category = "x11-browser-document-unverified"
    _require(
        browser._binding
        and binding._child is not None
        and binding._child.pid == browser.check_current() == target.pid,
        category,
    )
    anchors = binding._anchors

    def check_frames():
        if document is None:
            binding.recheck(deadline=deadline)
            return
        from . import stock_terminal_window as term_window
        from . import stock_window

        with binding._pinned_read(deadline=deadline) as read:
            _require(read.bus_id() == anchors.bus_id, category)
            frames = term_window._frames(
                read, anchors, binding._child.pid, binding._labels, 2
            )
            _require(
                term_window._chrome(
                    read, anchors, anchors.frame, binding._url, stock_window._STUDIO
                )
                == anchors,
                category,
            )
            (popup_frame,) = frames - {anchors.frame}
            popup = term_window._chrome(
                read,
                anchors,
                popup_frame,
                stock_window._BLANK_URL,
                term_window._TITLE,
                popup=True,
            )
            _require(popup.document == document, category)

    check_frames()
    target_doc = anchors.document if document is None else document
    with binding._pinned_read(deadline=deadline) as read:
        _require(read.bus_id() == anchors.bus_id, category)
        body = read._query(
            "call",
            target_doc,
            "org.a11y.atspi.Component",
            "GetExtents",
            b"(iiii)",
            "u",
            "0",  # ATSPI_COORD_TYPE_SCREEN
        )
    parts = body.split(b" ")
    _require(
        len(parts) == 4
        and all(re.fullmatch(rb"-?(?:0|[1-9][0-9]{0,9})", p) for p in parts),
        category,
    )
    x, y, width, height = rect = tuple(map(int, parts))
    _require(
        all(-32768 <= n <= 32767 for n in rect)
        and x <= target.root_x < x + width
        and y <= target.root_y < y + height,
        category,
    )
    check_frames()
    return rect


def _create(record, context, base):
    def range_(request=(0, 0), events=(0, 0), died=0):
        return bytes(request) + bytes(14) + bytes(events) + bytes(5) + bytes((died,))

    ranges = (
        range_(request=(1, 1), events=(4, 5), died=1),
        range_(events=(17, 18)),
        range_(events=(21, 21)),
        range_(events=(35, 35)),
    )
    return pack(
        "<BBHIB3xIII", record, 1, 30, context, 0, 1, len(ranges), base
    ) + b"".join(ranges)


def _scope(control, target, xres, record, context, deadline):
    return delivery.Scope(
        control.exchange(pack("<BBH", xres, 1, 1), deadline),
        control.exchange(
            pack("<BBHIII", xres, 4, 4, 1, target.resource_base, 2), deadline
        ),
        control.exchange(pack("<BBHI", 3, 0, 2, target.window), deadline),
        control.exchange(pack("<BBHI", record, 4, 2, context), deadline),
    )


@dataclass(repr=False, slots=True)
class ClickObservation:
    """A receipt becomes available only after successful scope and closure."""

    _pair: delivery.DeliveredPair | None = None

    @property
    def receipt(self):
        _require(self._pair is not None, "x11-record-delivery-incomplete")
        return self._pair


@contextmanager
def collect_click(browser, binding, *, session, window, point, deadline):
    """Arm one scoped core pair; collect after the caller's separate GUI action.

    Use a current StockBrowser existing-tab binding, a positively reviewed
    active Xorg session and the externally established XID/screen point. The
    caller owns the timed action. Missing or unsupported input aborts the
    attempt; no automatic retry or fallback. Work only on the already admitted
    disposable desktop. As with AT-SPI alone, this samples current state and
    cannot exclude a transient covering window, focus change or away-and-back.
    """
    now = monotonic()
    _require(
        type(browser) is stock_browser.StockBrowser
        and type(binding) is stock_window._WindowBinding
        and browser._binding
        and browser._navigation_started
        and browser not in _ACTIVE
        and type(window) is int
        and 0 < window <= 0xFFFFFFFF
        and type(point) is tuple
        and len(point) == 2
        and all(type(n) is int and 0 <= n <= 32767 for n in point)
        and type(deadline) in (float, int)
        and now < deadline < float("inf"),
        "x11-collector-admission-unverified",
    )
    deadline = min(deadline, now + _MAX_SECONDS)
    observation = ClickObservation()
    _ACTIVE.add(browser)
    try:
        pid = browser.check_current()
        env = stock_browser._environment(browser._home, browser._desktop)
        display, auth = env.get("DISPLAY"), env.get("XAUTHORITY")
        _require(
            env.get("XDG_SESSION_TYPE") == "x11"
            and "WAYLAND_DISPLAY" not in env
            and isinstance(display, str)
            and re.fullmatch(r":(?:0|[1-9][0-9]{0,2})", display)
            and auth is not None,
            "x11-desktop-profile-unverified",
        )
        session_stamp = _login_session(session, display, deadline)
        path = _X_SOCKETS / ("X" + display[1:])
        with ExitStack() as files:
            raw_control = _connect(files, path, deadline)
            server = _Server(files, path, raw_control)
            raw_data = _connect(files, path, deadline)
            _require(_peer(raw_data) == server.peer, "x11-record-server-changed")
            server.current()
            _require(
                _login_session(session, display, deadline, server_pid=server.peer[0])
                == session_stamp,
                "x11-desktop-profile-changed",
            )
            server.current()
            cookie, authority = _authority(
                files,
                Path(auth),
                display[1:],
                server=server,
                vt=session_stamp[1],
                deadline=deadline,
            )
            control = _Wire(raw_control, cookie, deadline)
            data = _Wire(raw_data, cookie, deadline)
            del cookie
            _require(
                control.root == data.root != window
                and control.mask == data.mask
                and control.base != data.base,
                "x11-record-connection-unverified",
            )
            xres, record = _versions(control, deadline)
            base = _recipient(control, xres, window, pid, deadline)
            target = delivery.Target(pid, base, window, control.root, *point)
            rect = _browser_point(browser, binding, target, deadline)
            _covers_document(control, target, rect, deadline)
            _pointer(control, target, deadline)
            context = control.base | (control.mask & -control.mask)
            wire_deadline = min(deadline, monotonic() + _WIRE_SECONDS)
            control.request(_create(record, context, base), wire_deadline)
            _focus(control, wire_deadline)  # Create was processed before Enable.
            enable = pack("<BBHI", record, 5, 2, context)
            seq = data.request(enable, wire_deadline)
            verifier = delivery.RecordDelivery(
                target,
                xres_opcode=xres,
                record_opcode=record,
                context=context,
                enable_request=enable,
                enable_sequence=seq,
            )
            verifier.feed_reply(data.reply(seq, wire_deadline))
            verifier.check_scope(
                _scope(control, target, xres, record, context, wire_deadline)
            )
            server.current()
            binding.recheck(deadline=wire_deadline)
            _require(browser.check_current() == pid, "x11-browser-document-unverified")
            _pointer(control, target, wire_deadline)
            data.quiet(wire_deadline)
            yield observation

            while len(verifier._times) != 2:
                verifier.feed_reply(data.reply(seq, wire_deadline))
            _pointer(control, target, wire_deadline)
            _require(
                _browser_point(browser, binding, target, wire_deadline) == rect,
                "x11-browser-document-changed",
            )
            _covers_document(control, target, rect, wire_deadline)
            server.current()
            verifier.check_scope(
                _scope(control, target, xres, record, context, wire_deadline)
            )
            control.request(pack("<BBHI", record, 6, 2, context), wire_deadline)
            while not verifier._ended:
                verifier.feed_reply(data.reply(seq, wire_deadline))
            # A round trip on the RECORD connection fences any trailing old
            # reply. The ordered control round trip also checks FreeContext.
            _focus(data, wire_deadline)
            data.quiet(wire_deadline)
            control.request(pack("<BBHI", record, 7, 2, context), wire_deadline)
            _focus(control, wire_deadline)
            control.quiet(wire_deadline)
            pair = verifier.finish()
            server.current()
            _authority_current(authority, deadline)
            _require(
                _login_session(session, display, deadline, server_pid=server.peer[0])
                == session_stamp,
                "x11-desktop-profile-changed",
            )
            server.current()
            binding.recheck(deadline=deadline)
            _require(browser.check_current() == pid, "x11-browser-document-unverified")
        _remaining(deadline)
        observation._pair = pair
    except (OSError, stock_browser.BrowserUnverified, stock_window.WindowUnverified):
        raise delivery.DeliveryUnverified(
            "x11-collector-transport-unverified"
        ) from None
    finally:
        _ACTIVE.remove(browser)

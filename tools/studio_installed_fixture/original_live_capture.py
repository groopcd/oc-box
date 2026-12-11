"""Exact Original role crops for the admitted disposable GNOME/Xorg seat."""

from array import array
from contextlib import ExitStack
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import re
import resource
import secrets
import select
import signal
import socket
import stat
import struct
import subprocess
import termios
from time import monotonic

from . import original_area_capture as area
from .original_pipewire_peer import PipeWireAdmission
from . import original_visible_pair as pair
from . import stock_browser, stock_window, x11_collect as x11


_SEAT = "stock-original-capture-seat-unverified"
_WORKER = "stock-original-capture-worker-unverified"
_REQUEST = struct.Struct("=QQ10I")
_RESULT = struct.Struct("=II")
_CREDENTIALS = struct.Struct("=iII")
_MAX_WORKER = 1024**2
_MFD_EXEC = getattr(os, "MFD_EXEC", 0x0010)  # Linux UAPI, before Python exported it.
_REAP_RESERVE = 0.25
_NATIVE_LIMIT = 8


def _worker_image(admission):
    fd = admission.worker_fd
    info = os.fstat(fd)
    area._require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid in (0, os.getuid())
        and info.st_mode & stat.S_IXUSR
        and not info.st_mode & 0o7022
        and 4 < info.st_size <= _MAX_WORKER
        and fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY,
        _WORKER,
    )
    data = os.pread(fd, info.st_size + 1, 0)
    area._require(
        len(data) == info.st_size
        and data.startswith(b"\x7fELF")
        and sha256(data).hexdigest() == admission.worker_sha256
        and stock_window._file_stamp(os.fstat(fd)) == stock_window._file_stamp(info),
        _WORKER,
    )
    copy = os.memfd_create(
        "studio-original-worker",
        os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | _MFD_EXEC,
    )
    try:
        area._require(os.write(copy, data) == len(data), _WORKER)
        os.fchmod(copy, 0o500)
        fcntl.fcntl(copy, fcntl.F_ADD_SEALS, area._SEALS)
        return copy
    except BaseException:
        os.close(copy)
        raise


def _reply(wire, pid, kind, deadline):
    loans = []
    try:
        peer = None
        cmsg_space = socket.CMSG_SPACE(_CREDENTIALS.size) + socket.CMSG_SPACE(
            array("i").itemsize
        )
        wire.settimeout(x11._remaining(deadline))
        packet, controls, flags, _ = wire.recvmsg(
            _RESULT.size, cmsg_space, socket.MSG_CMSG_CLOEXEC
        )
        valid = True
        for level, message, data in controls:
            if (level, message) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                rights = array("i")
                rights.frombytes(data[: len(data) - len(data) % rights.itemsize])
                loans.extend(rights)
                valid &= len(data) == len(rights) * rights.itemsize
            elif (
                (level, message) == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS)
                and peer is None
                and len(data) == _CREDENTIALS.size
            ):
                peer = _CREDENTIALS.unpack(data)
            else:
                valid = False
        area._require(
            valid
            and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
            and len(packet) == _RESULT.size
            and len(controls) == kind
            and len(loans) == kind - 1
            and peer == (pid, os.getuid(), os.getgid())
            and _RESULT.unpack(packet)[0] == kind
            and all(fd >= 3 for fd in loans),
            _WORKER,
        )
        wire.settimeout(x11._remaining(deadline))
        # An empty extra message still has credentials (MSG_CTRUNC here).
        trailing, _, flags, _ = wire.recvmsg(1)
        area._require(not trailing and not flags, _WORKER)
        return _RESULT.unpack(packet)[1], loans.pop() if loans else None
    finally:
        for fd in loans:
            os.close(fd)


def _reap(process, pidfd, deadline):
    readable, _, _ = select.select([pidfd], [], [], x11._remaining(deadline))
    area._require(readable, _WORKER)
    result = os.waitid(os.P_PIDFD, pidfd, os.WEXITED | os.WNOHANG)
    area._require(result is not None and result.si_pid == process.pid, _WORKER)
    ordinary = result.si_code == os.CLD_EXITED
    process.returncode = result.si_status if ordinary else -result.si_status
    return ordinary and result.si_status == 0


def _run_worker(image, packet, descriptors, *, kind, deadline):
    wire, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    loan = pidfd = None
    process = None
    try:
        with wire, child:
            for endpoint in (wire, child):
                endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            process = subprocess.Popen(
                [f"/proc/self/fd/{image}"],
                cwd="/",
                env={"LANG": "C.UTF-8"},
                stdin=child,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                pass_fds=(image,),
                start_new_session=True,
            )
            child.close()
            pidfd = os.pidfd_open(process.pid)
            wire.settimeout(x11._remaining(deadline))
            sent = wire.sendmsg(
                [packet],
                [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", descriptors))],
            )
            area._require(sent == len(packet), _WORKER)
            wire.shutdown(socket.SHUT_WR)
            serial, loan = _reply(wire, process.pid, kind, deadline)
            area._require(
                _reap(process, pidfd, deadline) and monotonic() < deadline, _WORKER
            )
            frame, loan = loan, None
            return serial, frame
    finally:
        if loan is not None:
            os.close(loan)
        try:
            if process is not None and process.returncode is None:
                if pidfd is None:  # Exclusive unreaped child; no success possible.
                    process.kill()
                    process.wait(timeout=_REAP_RESERVE)
                else:
                    try:
                        # Let an in-flight worker reach its own ordered Stop
                        # even after refusal or interruption of the parent.
                        _reap(process, pidfd, deadline)
                    except (area.AreaUnverified, x11.delivery.DeliveryUnverified):
                        try:
                            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        _reap(process, pidfd, monotonic() + _REAP_RESERVE)
        finally:
            if pidfd is not None:
                os.close(pidfd)


def _tty_review(review, *, deadline):
    """Show only the approved scope on the operator's foreground tty."""
    challenge = ("capture " + secrets.token_hex(4)).encode("ascii")
    width, height = review.binding.stage_size
    prompt = f"\nStudio Original OpenCode: exact GNOME stage crops ({width}x{height})\n"
    for label, rect in zip(
        ("Sent bubble", "Assistant text", "Copy response glyph"),
        review.rects,
        strict=True,
    ):
        x, y, w, h = rect
        prompt += f"  {label}: x={x}, y={y}, width={w}, height={h}\n"
    prompt += (
        "These three rectangles only, twice; cursor hidden. Keep Original in place.\n"
        f"Type {challenge.decode('ascii')} and press Enter to approve: "
    )
    fd = os.open("/dev/tty", os.O_RDWR | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY)
    try:

        def foreground():
            return (
                os.isatty(fd)
                and os.tcgetpgrp(fd) == os.getpgrp()
                and termios.tcgetattr(fd)[3] & termios.ICANON
            )

        data = prompt.encode("ascii")
        area._require(
            foreground()
            and not select.select([fd], [], [], 0)[0]
            and select.select([], [fd], [], x11._remaining(deadline))[1]
            and os.write(fd, data) == len(data),
            area._APPROVAL,
        )
        area._require(
            select.select([fd], [], [], x11._remaining(deadline))[0], area._APPROVAL
        )
        if foreground() and os.read(fd, 64) == challenge + b"\n" and foreground():
            return review
    finally:
        os.close(fd)
    return None


def _geometry(wire, window, deadline):
    result = wire.exchange(struct.pack("<BBHI", 14, 0, 2, window), deadline).reply
    area._require(len(result) == 32 and result[1] > 0, _SEAT)
    root, x, y, width, height, border = struct.unpack_from("<IhhHHH", result, 8)
    area._require(root == wire.root and width > 0 and height > 0, _SEAT)
    return x, y, width, height, border


def _attributes(wire, window, deadline):
    result = wire.exchange(struct.pack("<BBHI", 3, 0, 2, window), deadline).reply
    area._require(len(result) == 44, _SEAT)
    klass = struct.unpack_from("<H", result, 12)[0]
    state = result[26]
    area._require(klass in (1, 2) and state <= 2, _SEAT)
    return klass, state


def _tree(wire, window, deadline):
    reply = wire.exchange(struct.pack("<BBHI", 15, 0, 2, window), deadline).reply
    area._require(len(reply) >= 32, _SEAT)
    root, parent, count = struct.unpack_from("<IIH", reply, 8)
    area._require(
        root == wire.root and count <= 128 and len(reply) == 32 + count * 4, _SEAT
    )
    return parent, tuple(child for (child,) in struct.iter_unpack("<I", reply[32:]))


def _window_rect(wire, window, deadline, *, border):
    _, _, width, height, edge = _geometry(wire, window, deadline)
    request = struct.pack("<BBHIIhh", 40, 0, 4, window, wire.root, 0, 0)
    reply = wire.exchange(request, deadline).reply
    area._require(len(reply) == 32 and reply[1] == 1, _SEAT)
    x, y = struct.unpack_from("<hh", reply, 12)
    edge = edge if border else 0
    return pair._Rect(x - edge, y - edge, width + 2 * edge, height + 2 * edge)


def _overlaps(left, right):
    return (
        left.x < right.right
        and right.x < left.right
        and left.y < right.bottom
        and right.y < left.bottom
    )


def _clear_above(wire, window, crops, deadline):
    for _ in range(8):
        parent, _ = _tree(wire, window, deadline)
        area._require(parent > 0 and parent != window, _SEAT)
        _, siblings = _tree(wire, parent, deadline)
        area._require(siblings.count(window) == 1, _SEAT)
        # QueryTree gives siblings bottom-to-top. Input-only windows do not paint.
        for sibling in siblings[siblings.index(window) + 1 :]:
            if _attributes(wire, sibling, deadline) == (1, 2):
                rect = _window_rect(wire, sibling, deadline, border=True)
                area._require(not any(_overlaps(rect, crop) for crop in crops), _SEAT)
        if parent == wire.root:
            return
        area._require(_attributes(wire, parent, deadline) == (1, 2), _SEAT)
        bounds = _window_rect(wire, parent, deadline, border=False)
        area._require(all(bounds.contains(crop) for crop in crops), _SEAT)
        window = parent
    raise area.AreaUnverified(_SEAT)


class _X11Window:
    def __init__(self, browser, tab, session, window, display, files, deadline):
        self.browser, self.tab, self.manager = browser, tab, tab._manager
        self.session, self.window, self.display = session, window, display
        self.env = stock_browser._environment(browser._home, browser._desktop)
        area._require(
            self.env.get("XDG_CURRENT_DESKTOP") == "GNOME"
            and self.env.get("XDG_SESSION_TYPE") == "x11"
            and self.env.get("DISPLAY") == display
            and re.fullmatch(r":(?:0|[1-9][0-9]{0,2})", display)
            and "XAUTHORITY" in self.env,
            _SEAT,
        )
        number = display[1:]
        path = x11._X_SOCKETS / ("X" + number)
        raw = x11._connect(files, path, deadline)
        self.server = x11._Server(files, path, raw)
        self.seat = x11._login_session(
            session, display, deadline, server_pid=self.server.peer[0]
        )
        cookie, self.authority = x11._authority(
            files,
            Path(self.env["XAUTHORITY"]),
            number,
            server=self.server,
            vt=self.seat[1],
            deadline=deadline,
        )
        self.wire = x11._Wire(raw, cookie, deadline)
        self.xres = x11._extension(self.wire, b"X-Resource", deadline)
        version = self.wire.exchange(
            struct.pack("<BBHBB2x", self.xres, 0, 2, 1, 2), deadline
        ).reply
        area._require(
            len(version) == 32 and struct.unpack_from("<HH", version, 8) == (1, 2),
            _SEAT,
        )
        self.pid = browser.check_current()
        self.base = x11._recipient(self.wire, self.xres, window, self.pid, deadline)
        stage = _geometry(self.wire, self.wire.root, deadline)
        area._require(stage[0:2] == (0, 0) and stage[4] == 0, _SEAT)
        self.stage = stage
        self.check(deadline)
        with self.manager._observation(deadline=deadline) as read:
            document = pair._rect(read, self.manager._anchors.document)
            area._require(
                _window_rect(self.wire, window, deadline, border=False).contains(
                    document
                ),
                _SEAT,
            )

    def check(self, deadline, crops=()):
        wire, window = self.wire, self.window
        self.server.current()
        x11._authority_current(self.authority, deadline)
        area._require(
            x11._login_session(
                self.session, self.display, deadline, server_pid=self.server.peer[0]
            )
            == self.seat
            and self.browser._binding is self.tab
            and self.tab._manager is self.manager
            and self.manager._child is self.tab._child
            and self.tab._child.pid == self.browser.check_current() == self.pid
            and _geometry(wire, wire.root, deadline) == self.stage
            and window != wire.root
            and x11._focus_matches(wire, x11._focus(wire, deadline), window, deadline)
            and _attributes(wire, window, deadline) == (1, 2)
            and x11._recipient(wire, self.xres, window, self.pid, deadline)
            == self.base,
            _SEAT,
        )
        if crops:
            rect = _window_rect(wire, window, deadline, border=False)
            area._require(all(rect.contains(crop, 1) for crop in crops), _SEAT)
            _clear_above(wire, window, crops, deadline)


class _SeatedSource:
    def __init__(self, browser, tab, admission, files, deadline):
        self.admission, self.manager = admission, tab._manager
        self.window = admission._window
        area._require(self.window.browser is browser and self.window.tab is tab, _SEAT)
        self.image = _worker_image(admission)
        files.callback(os.close, self.image)
        profile = admission._lease.profile
        self.bus, self.pipewire = profile.session_bus.path, profile.pipewire.path
        self.paths = {
            self.bus: profile.session_bus.stamp,
            self.pipewire: profile.pipewire.stamp,
        }
        self.pipewire_process = admission._lease.serving
        self.crops = ()
        self.retired = None
        self.binding = area.AreaBinding(
            self.window.seat,
            admission,
            self.paths[self.pipewire],
            self.manager,
            self.window.stage[2:4],
        )
        self.current(deadline=deadline)
        self.serial, _ = self._worker(deadline=deadline)

    @staticmethod
    def _socket_stamp(path):
        info = path.lstat()
        area._require(
            stat.S_ISSOCK(info.st_mode)
            and info.st_uid == os.getuid()
            and path.resolve(strict=True) == path,
            _SEAT,
        )
        return stock_window._file_stamp(info)

    def _connect(self, files, path, peer, deadline, *, alternate_peer=None):
        area._require(self._socket_stamp(path) == self.paths[path], _SEAT)
        wire = files.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        wire.settimeout(x11._remaining(deadline))
        wire.connect(str(path))
        allowed = (peer,) if alternate_peer is None else (peer, alternate_peer)
        area._require(
            x11._peer(wire) in allowed and self._socket_stamp(path) == self.paths[path],
            _SEAT,
        )
        return wire

    def current(self, *, deadline):
        area._require(
            self.admission.current(deadline=deadline) is self.admission
            and self._socket_stamp(self.bus) == self.paths[self.bus]
            and self._socket_stamp(self.pipewire) == self.paths[self.pipewire],
            _SEAT,
        )
        self.window.check(deadline, self.crops)
        return self.binding

    def scope(self, rects, deadline):
        area._require(area._rects(rects, self.binding.stage_size), _SEAT)
        crops = tuple(pair._Rect(*rect) for rect in rects)
        with self.manager._observation(deadline=deadline) as read:
            document = pair._rect(read, self.manager._anchors.document)
            area._require(all(document.contains(crop, 1) for crop in crops), _SEAT)
        self.crops = crops
        self.current(deadline=deadline)

    def _worker(self, *, deadline, rect=None):
        desktop = self.admission
        now = monotonic()
        end = min(now + _NATIVE_LIMIT, deadline - _REAP_RESERVE)
        stop = end - _REAP_RESERVE
        frame = stop - (0.8 if rect else 0.1)
        area._require(now < frame, _WORKER)
        packet = _REQUEST.pack(
            int(frame * 1e6),
            int(stop * 1e6),
            *self.binding.stage_size,
            self.serial if rect else 0,
            *(rect or (0, 0, 0, 0)),
            *desktop.compositor,
        )
        with ExitStack() as files:
            bus = self._connect(
                files,
                self.bus,
                desktop.bus_peer,
                frame,
                alternate_peer=desktop.pipewire_peer,
            )
            fds = (bus.fileno(), desktop.compositor_pidfd)
            if rect is None:
                return _run_worker(self.image, packet, fds, kind=1, deadline=end)
            connection = self._connect(
                files, self.pipewire, desktop.pipewire_peer, frame
            )
            peer = files.enter_context(
                self.pipewire_process.accepted(connection, frame)
            )
            self.current(deadline=frame)
            peer.recheck(frame)
            # The parent retains the same client OFD until after native
            # retirement, exact worker reap and the accepted endpoint recheck.
            # The worker receives a duplicate; the parent sends no PW traffic.
            serial, fd = _run_worker(
                self.image, packet, (*fds, connection.fileno()), kind=2, deadline=end
            )
            try:
                self.current(deadline=deadline)
                peer.recheck(deadline)
            except BaseException:
                if fd is not None:
                    os.close(fd)
                raise
            return serial, fd

    def record(self, request, *, deadline):
        self.retired = None
        serial, fd = self._worker(rect=request.rect, deadline=deadline)
        try:
            area._require(serial == self.serial and fd is not None, _WORKER)
            width, height = request.rect[2:]
            stride = width * 4
            count = stride * height
            stream = object()
            frame = area.AreaFrame(
                request,
                stream,
                request.rect,
                (width, height),
                "BGRx",
                (0, stride, count, count),
                fd,
            )
            # The worker only loans a frame after Stop/Closed and independent
            # PipeWire retirement. _run_worker also required EOF and exact reap.
            self.retired = area.RetiredArea(request, stream)
            return frame
        except BaseException:
            if fd is not None:
                os.close(fd)
            raise

    def retire(self, request, *, deadline):
        retired, self.retired = self.retired, None
        area._require(
            retired is not None
            and retired.request is request
            and monotonic() < deadline,
            area._RETIREMENT,
        )
        return retired


def observe_original_pair(
    browser,
    tab,
    *,
    desktop,
    native_origin,
    root,
    owner_tab_sha256,
    seed_title,
    prompt,
    reply,
    seed_point,
    copy_point,
    deadline,
    operator=None,
    operator_step=None,
):
    """One exact operator review followed by two independently sampled roles."""
    from .original_capture_admission import DesktopAdmission
    from .operator_coordination import CropReview, ExerciseOperator

    area._require(
        type(desktop) is DesktopAdmission
        and desktop._browser is browser
        and desktop._tab is tab
        and type(browser) is stock_browser.StockBrowser
        and type(tab) is stock_window._ExistingTab
        and browser._binding is tab
        and tab._armed
        and tab._spent
        and type(tab._child) is stock_window._Owned
        and type(tab._manager) is stock_window._WindowBinding
        and tab._manager._child is tab._child
        and type(desktop.window) is int
        and 0 < desktop.window < 2**32
        and area._ints(desktop.compositor, 3)
        and 1 < desktop.compositor[0] < 2**31
        and desktop.compositor[1:] == (os.getuid(), os.getgid())
        and type(desktop.compositor_pidfd) is int
        and desktop.compositor_pidfd >= 3
        and area._ints(desktop.bus_peer, 3)
        and area._ints(desktop.pipewire_peer, 3)
        and type(desktop.pipewire_server) is PipeWireAdmission
        and type(desktop.worker_fd) is int
        and desktop.worker_fd >= 3
        and type(desktop.worker_sha256) is str
        and stock_window._SHA.fullmatch(desktop.worker_sha256) is not None
        and type(deadline) in (int, float)
        and monotonic() < deadline < float("inf")
        and (
            (operator is None and operator_step is None)
            or (
                type(operator) is ExerciseOperator
                and operator._scope.browser == browser._browser
                and operator.crop_role(operator_step) is not None
            )
        ),
        _SEAT,
    )
    deadline = min(deadline, monotonic() + area._REVIEW_SECONDS)

    def approve(review, *, deadline):
        if operator is None:
            return _tty_review(review, deadline=deadline)
        operator.crop(
            CropReview(review.binding.stage_size, review.rects),
            manager_url=tab._url,
            deadline=deadline,
            step=operator_step,
        )
        return review

    try:
        stock_browser._driver_process()
        area._require(resource.getrlimit(resource.RLIMIT_CORE) == (0, 0), _SEAT)
        desktop.claim(owner_tab_sha256, deadline=deadline)
        signal.pidfd_send_signal(desktop.compositor_pidfd, 0)
        proc = f"/proc/self/fdinfo/{desktop.compositor_pidfd}"
        with open(proc, "rb") as stream:
            info = stream.read(256)
        expected = f"\nPid:\t{desktop.compositor[0]}\n".encode("ascii")
        area._require(len(info) < 256 and info.count(expected) == 1, _SEAT)
        with ExitStack() as files:
            source = _SeatedSource(browser, tab, desktop, files, deadline)
            rects = pair.plan_visible_pair_crops(
                tab,
                native_origin=native_origin,
                root=root,
                seed_point=seed_point,
                copy_point=copy_point,
                deadline=deadline,
            )
            source.scope(rects, deadline)
            capture = area.AreaCapture(
                source.binding,
                rects,
                deadline=deadline,
                current=source.current,
                approve=approve,
                record_area=source.record,
                retire_area=source.retire,
            )
            result = pair.observe_visible_pair(
                tab,
                native_origin=native_origin,
                root=root,
                owner_tab_sha256=owner_tab_sha256,
                seed_title=seed_title,
                prompt=prompt,
                reply=reply,
                seed_point=seed_point,
                copy_point=copy_point,
                capture=capture,
                deadline=deadline,
            )
            source.current(deadline=deadline)
            serial, _ = source._worker(deadline=deadline)
            area._require(serial == source.serial, _SEAT)
            source.current(deadline=deadline)
            return result
    except (area.AreaUnverified, stock_window.WindowUnverified):
        raise
    except Exception:
        raise area.AreaUnverified(_SEAT) from None

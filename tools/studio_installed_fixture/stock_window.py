"""Read-only AT-SPI window/tab binding and observations for the Studio fixture.

This is not an input driver, a full browser oracle, or a runnable tool. A
successful sample does not certify trusted input or authorize any action.
"""

from base64 import urlsafe_b64encode
from codecs import escape_decode
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
import select
import socket
import stat
import struct
import subprocess
from time import monotonic, sleep


_BUSCTL = Path("/usr/bin/busctl")
_DBUS = "org.freedesktop.DBus"
_REGISTRY = "org.a11y.atspi.Registry"
_AX = "org.a11y.atspi.Accessible"
_DOCUMENT = "org.a11y.atspi.Document"
_ROOT = "/org/a11y/atspi/accessible/root"
_NAME = re.compile(rb":[0-9]{1,10}\.[0-9]{1,10}")
_PATH = re.compile(rb"/org/a11y/atspi/accessible/(?:[A-Za-z0-9_]+/)*[A-Za-z0-9_]+")
_NUMBER = re.compile(rb"(?:0|[1-9][0-9]{0,9})")
# busctl's terse, typed output. Refuse escape forms outside the needed subset.
_STRING = re.compile(
    rb'"((?:[^"\\\r\n]|\\(?:[\\\"abfnrtv]|x[0-9a-fA-F]{2}|[0-3][0-7]{2}))*)"'
)
_STUDIO = "Studio manager"
_BLANK_URL = "about:blank"
_MANAGER_URL = re.compile(
    r"http://manager\.([0-9a-f]{32})\.localhost:([1-9][0-9]{0,4})/studio"
)
_NATIVE_ORIGIN = re.compile(
    r"http://native\.([0-9a-f]{32})\.localhost:([1-9][0-9]{0,4})"
)
_SESSION_ID = re.compile(r"ses[A-Za-z0-9_-]{1,125}")
_SHA = re.compile(r"[0-9a-f]{64}")
# Document URL attribute and window labels for the admitted stock browser.
_BROWSERS = {
    "brave": (
        "URI",
        (
            ("Brave", "Brave Browser", "brave", "brave-browser"),
            (
                "Studio manager - Brave",
                "Studio manager - Brave Browser",
                "Studio manager - Audio playing - Brave",
                "Studio manager - Audio playing - Brave Browser",
            ),
        ),
    ),
    "firefox": (
        "DocURL",
        (
            ("Firefox", "Mozilla Firefox", "firefox"),
            ("Studio manager — Mozilla Firefox", "Studio manager — Firefox"),
        ),
    ),
}
# Debian Mozilla package 161.0~build1. The first ELF execs the second in the
# same PID with the original argv. This is not a generic wrapper allowance.
_DEBIAN_FIREFOX_LAUNCH = (
    (
        Path("/usr/lib/firefox/firefox"),
        "87032e80d53e57ae469ee15cbb789db6927cc103b0f89e498d713a79ef3a38f5",
    ),
    (
        Path("/usr/lib/firefox/firefox-bin"),
        "81f388e02eb47d67331b0ebb5f5569b43fe65cf9fc65564c40656bcf76ed12d0",
    ),
)
_LAUNCH_BYTES = 1024 * 1024
_LIMIT = 8192
_CALLS = 1536
_NODES = 512
_CHILDREN = 64
_DEPTH = 14
_SNAPSHOT_SECONDS = 10
_CALL_SECONDS = 0.6
_NAVIGATION_SECONDS = 60
# Only fixed first-party structure from web_manager_page and web_studio_composer.
_STRUCTURE = frozenset(
    ("landmark", "section", "panel", "filler", "grouping", "redundant object", "header")
)
_COMPOSER_DIVS = (
    ("id", "workspace-studio-composer"),
    ("class", "compose"),
    ("class", "compose-foot"),
)
_MARKUP_KEYS = {b"tag", b"id", b"class"}
_SEND_NODES = 64
_TURN_NODES = 384
_TURN_ROWS = 16  # A small pre-seeded fixture, never a partial history scan.
# Public AtspiStateType bit indices in Accessible.GetState's two uint32s.
(
    _ACTIVE,
    _DEFUNCT,
    _EDITABLE,
    _ENABLED,
    _ICONIFIED,
    _SELECTED,
    _SENSITIVE,
    _SHOWING,
    _STALE,
    _VISIBLE,
) = (
    1,
    6,
    7,
    8,
    15,
    23,
    24,
    25,
    27,
    30,
)


class WindowUnverified(Exception):
    """Fixed refusal category, never browser/desktop data."""


def _require(ok, category):
    if not ok:
        raise WindowUnverified(category)


def _safe_system_file(path):
    _require(
        isinstance(path, Path)
        and any(path.is_relative_to(base) for base in ("/usr", "/opt"))
        and path.resolve(strict=True) == path,
        "stock-executable-unverified",
    )
    for member in (path, *path.parents):
        info = member.lstat()
        _require(
            info.st_uid == 0 and not info.st_mode & 0o022, "stock-executable-unverified"
        )
    _require(path.is_file() and os.access(path, os.X_OK), "stock-executable-unverified")


def _identity(info):
    return info.st_dev, info.st_ino


def _file_stamp(info):
    return (
        *_identity(info),
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


@contextmanager
def _launch_files(browser, command, binary):
    if command in (binary, str(binary)):
        yield ()
        return
    launcher, executable = _DEBIAN_FIREFOX_LAUNCH
    _require(
        browser == "firefox"
        and command in (launcher[0], str(launcher[0]))
        and binary == executable[0],
        "stock-window-admission-unverified",
    )
    with ExitStack() as stack:
        pins = []
        try:
            for path, digest in (launcher, executable):
                initial = _file_stamp(path.lstat())
                _safe_system_file(path)
                source = stack.enter_context(
                    os.fdopen(
                        os.open(
                            path,
                            os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                        ),
                        "rb",
                    )
                )
                fd = source.fileno()
                info = os.fstat(fd)
                _require(
                    _file_stamp(info) == initial and 0 < info.st_size <= _LAUNCH_BYTES,
                    "stock-launch-files-unverified",
                )
                data = source.read(_LAUNCH_BYTES + 1)
                _require(
                    len(data) == info.st_size
                    and sha256(data).hexdigest() == digest
                    and _file_stamp(os.fstat(fd))
                    == _file_stamp(path.lstat())
                    == initial,
                    "stock-launch-files-unverified",
                )
                pins.append((path, fd, initial))
        except OSError:
            raise WindowUnverified("stock-launch-files-unverified") from None
        yield tuple(pins)


class _Owned:
    def __init__(self, process, binary, executable, pidfd, launch=()):
        self.pid = process.pid
        self.exe = executable
        self.binary = binary
        self.pidfd = pidfd
        self.launch = launch

    def check(self):
        for path, fd, stamp in self.launch:
            _safe_system_file(path)
            _require(
                _file_stamp(os.fstat(fd)) == _file_stamp(path.lstat()) == stamp,
                "stock-launch-files-changed",
            )
        if self.launch:
            _require(
                _file_stamp(os.fstat(self.exe)) == self.launch[-1][2],
                "stock-launch-files-changed",
            )
        # WNOWAIT leaves exit custody with the owning driver. ECHILD refuses
        # unrelated/reaped processes. The pidfd identifies the original child
        # independently of the numeric PID used for /proc and D-Bus checks.
        _require(
            os.waitid(os.P_PIDFD, self.pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            is None,
            "stock-child-unverified",
        )
        proc = Path("/proc") / str(self.pid)
        expected = _identity(os.fstat(self.exe))
        _require(
            proc.stat().st_uid == os.getuid()
            and _identity((proc / "exe").stat()) == expected
            and _identity(self.binary.lstat()) == expected,
            "stock-child-unverified",
        )


def _socket_path():
    # This profile needs a pre-existing, pathname-based a11y bus. Do not use
    # ambient bus selectors or call org.a11y.Bus.GetAddress (which can start it).
    root = Path("/run/user") / str(os.getuid())
    directory = root / "at-spi"
    try:
        names = [
            entry.name
            for entry in os.scandir(directory)
            if re.fullmatch(r"bus(?:_[0-9]{1,3})?", entry.name)
        ]
    except OSError:
        names = []
    paths = [directory / name for name in sorted(names)]
    _require(
        len(paths) == 1 and paths[0].resolve(strict=True) == paths[0],
        "stock-local-accessibility-bus-unverified",
    )
    path = paths[0]
    for member in (root, directory):
        info = member.lstat()
        _require(
            stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.getuid()
            and not info.st_mode & (0o077 if member == root else 0o022),
            "stock-local-accessibility-bus-unverified",
        )
    info = path.lstat()
    _require(
        stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid(),
        "stock-local-accessibility-bus-unverified",
    )
    return path, _identity(info)


def _output(command, deadline, *, user=None, group=None):
    # This helper only owns the busctl reader, never signals the browser or
    # the accessibility service. Don't collect stderr or unbounded stdout.
    creds = (
        {"user": user, "group": group, "extra_groups": ()} if user is not None else {}
    )
    reader = subprocess.Popen(
        command,
        cwd="/",
        env={"PATH": os.defpath, "LC_ALL": "C.UTF-8"},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        **creds,
    )
    try:
        data = bytearray()
        fd = reader.stdout.fileno()
        while select.select([fd], [], [], max(0, deadline - monotonic()))[0]:
            _require(monotonic() < deadline, "stock-accessibility-read-timeout")
            part = os.read(fd, _LIMIT + 1 - len(data))
            if not part:
                _require(
                    reader.wait(timeout=max(0, deadline - monotonic())) == 0
                    and monotonic() < deadline
                    and data.endswith(b"\n")
                    and b"\n" not in data[:-1],
                    "stock-accessibility-read-unverified",
                )
                return bytes(data[:-1])
            data.extend(part)
            _require(len(data) <= _LIMIT, "stock-accessibility-read-limit")
        raise WindowUnverified("stock-accessibility-read-timeout")
    finally:
        reader.stdout.close()
        if reader.poll() is None:
            try:
                reader.kill()
                reader.wait(timeout=0.25)
            except (OSError, subprocess.SubprocessError):
                raise WindowUnverified(
                    "stock-accessibility-reader-cleanup-unverified"
                ) from None


def _number(raw):
    _require(_NUMBER.fullmatch(raw) is not None, "stock-accessibility-reply-unverified")
    value = int(raw)
    _require(value < 2**32, "stock-accessibility-reply-unverified")
    return value


def _text(raw):
    match = _STRING.fullmatch(raw)
    _require(
        match is not None and len(raw) <= 1024, "stock-accessibility-reply-unverified"
    )
    text = escape_decode(match[1])[0].decode("utf-8")
    _require(text.isprintable(), "stock-accessibility-reply-unverified")
    return text


def _reference(parts):
    _require(len(parts) == 2, "stock-accessibility-tree-unverified")
    bus, path = parts
    _require(
        bus.startswith(b'"')
        and bus.endswith(b'"')
        and _NAME.fullmatch(bus[1:-1])
        and path.startswith(b'"')
        and path.endswith(b'"')
        and _PATH.fullmatch(path[1:-1])
        and not path.endswith(b'/null"'),
        "stock-accessibility-tree-unverified",
    )
    return bus[1:-1].decode("ascii"), path[1:-1].decode("ascii")


def _markup(raw):
    """Keep only structural tokens from the bounded AT-SPI attribute map."""
    header, _, _ = raw.partition(b" ")
    count = _number(header)
    _require(count <= 48, "stock-markup-unverified")
    offset = len(header)
    seen, markup = set(), {}
    for _ in range(count):
        pair = []
        for _ in range(2):
            token = _STRING.match(raw, offset + 1)
            _require(
                raw[offset : offset + 1] == b" " and token is not None,
                "stock-markup-unverified",
            )
            pair.append(token)
            offset = token.end()
        key, value = pair
        # Attribute keys in this profile are literal ASCII tokens; reject
        # aliases/duplicates rather than allowing an escaped key to shadow one.
        key = key[1]
        _require(
            re.fullmatch(rb"[A-Za-z0-9_-]{1,64}", key) and key not in seen,
            "stock-markup-unverified",
        )
        seen.add(key)
        if key in _MARKUP_KEYS and value[1]:
            markup[key.decode("ascii")] = _text(value[0])
    _require(offset == len(raw), "stock-markup-unverified")
    return markup


_ROLE_ALIASES = {
    "button": "push button",
    "statusbar": "status bar",
}
_DBUS_MAX_BODY = 64 * 1024
_DBUS_CRED = struct.Struct("=iII")


def _dbus_pad(buf, align):
    rem = len(buf) % align
    if rem:
        buf.extend(b"\x00" * (align - rem))


def _dbus_align(pos, align):
    rem = pos % align
    return pos + (align - rem) if rem else pos


def _dbus_quote(raw):
    out = bytearray(b'"')
    for byte in raw:
        if byte == 0x22:
            out.extend(b'\\"')
        elif byte == 0x5C:
            out.extend(b"\\\\")
        elif byte == 0x0A:
            out.extend(b"\\n")
        elif byte == 0x0D:
            out.extend(b"\\r")
        elif byte == 0x09:
            out.extend(b"\\t")
        elif byte < 0x20 or byte == 0x7F:
            out.extend(f"\\x{byte:02x}".encode("ascii"))
        else:
            out.append(byte)
    out.append(0x22)
    return bytes(out)


def _dbus_put_str(buf, text):
    raw = text.encode("utf-8") if isinstance(text, str) else bytes(text)
    _dbus_pad(buf, 4)
    buf.extend(struct.pack("<I", len(raw)))
    buf.extend(raw)
    buf.append(0)


def _dbus_put_sig(buf, sig):
    raw = sig.encode("ascii") if isinstance(sig, str) else bytes(sig)
    buf.append(len(raw))
    buf.extend(raw)
    buf.append(0)


def _dbus_get_str(data, pos, endian):
    pos = _dbus_align(pos, 4)
    _require(pos + 4 <= len(data), "stock-accessibility-reply-unverified")
    (length,) = struct.unpack_from(endian + "I", data, pos)
    pos += 4
    _require(
        pos + length + 1 <= len(data) and data[pos + length] == 0,
        "stock-accessibility-reply-unverified",
    )
    return data[pos : pos + length], pos + length + 1


def _dbus_get_sig(data, pos):
    _require(pos < len(data), "stock-accessibility-reply-unverified")
    length = data[pos]
    pos += 1
    _require(
        pos + length + 1 <= len(data) and data[pos + length] == 0,
        "stock-accessibility-reply-unverified",
    )
    return data[pos : pos + length], pos + length + 1


def _dbus_format_terse(sig, body, pos, endian):
    if sig == b"s":
        raw, pos = _dbus_get_str(body, pos, endian)
        return _dbus_quote(raw), pos
    if sig == b"u":
        pos = _dbus_align(pos, 4)
        _require(pos + 4 <= len(body), "stock-accessibility-reply-unverified")
        (val,) = struct.unpack_from(endian + "I", body, pos)
        return str(val).encode("ascii"), pos + 4
    if sig == b"i":
        pos = _dbus_align(pos, 4)
        _require(pos + 4 <= len(body), "stock-accessibility-reply-unverified")
        (val,) = struct.unpack_from(endian + "i", body, pos)
        return str(val).encode("ascii"), pos + 4
    if sig == b"(so)":
        pos = _dbus_align(pos, 8)
        s_raw, pos = _dbus_get_str(body, pos, endian)
        o_raw, pos = _dbus_get_str(body, pos, endian)
        return _dbus_quote(s_raw) + b" " + _dbus_quote(o_raw), pos
    if sig == b"(iiii)":
        pos = _dbus_align(pos, 8)
        _require(pos + 16 <= len(body), "stock-accessibility-reply-unverified")
        vals = struct.unpack_from(endian + "iiii", body, pos)
        return f"{vals[0]} {vals[1]} {vals[2]} {vals[3]}".encode("ascii"), pos + 16
    if sig == b"au":
        pos = _dbus_align(pos, 4)
        _require(pos + 4 <= len(body), "stock-accessibility-reply-unverified")
        (byte_len,) = struct.unpack_from(endian + "I", body, pos)
        pos += 4
        _require(
            byte_len % 4 == 0 and pos + byte_len <= len(body),
            "stock-accessibility-reply-unverified",
        )
        count = byte_len // 4
        vals = struct.unpack_from(endian + f"{count}I", body, pos) if count else ()
        out = [str(count).encode("ascii")]
        out.extend(str(v).encode("ascii") for v in vals)
        return b" ".join(out), pos + byte_len
    if sig == b"a(so)":
        pos = _dbus_align(pos, 4)
        _require(pos + 4 <= len(body), "stock-accessibility-reply-unverified")
        (byte_len,) = struct.unpack_from(endian + "I", body, pos)
        if byte_len == 0:
            pad_end = _dbus_align(pos + 4, 8)
            return b"0", pad_end if pad_end <= len(body) else pos + 4
        pos = _dbus_align(pos + 4, 8)
        end = pos + byte_len
        _require(end <= len(body), "stock-accessibility-reply-unverified")
        pairs = []
        while pos < end:
            pos = _dbus_align(pos, 8)
            s_raw, pos = _dbus_get_str(body, pos, endian)
            o_raw, pos = _dbus_get_str(body, pos, endian)
            pairs.append(_dbus_quote(s_raw) + b" " + _dbus_quote(o_raw))
        _require(pos == end, "stock-accessibility-reply-unverified")
        return b" ".join([str(len(pairs)).encode("ascii"), *pairs]), end
    if sig == b"a{ss}":
        pos = _dbus_align(pos, 4)
        _require(pos + 4 <= len(body), "stock-accessibility-reply-unverified")
        (byte_len,) = struct.unpack_from(endian + "I", body, pos)
        if byte_len == 0:
            pad_end = _dbus_align(pos + 4, 8)
            return b"0", pad_end if pad_end <= len(body) else pos + 4
        pos = _dbus_align(pos + 4, 8)
        end = pos + byte_len
        _require(end <= len(body), "stock-accessibility-reply-unverified")
        items = []
        while pos < end:
            pos = _dbus_align(pos, 8)
            k_raw, pos = _dbus_get_str(body, pos, endian)
            v_raw, pos = _dbus_get_str(body, pos, endian)
            items.append(_dbus_quote(k_raw) + b" " + _dbus_quote(v_raw))
        _require(pos == end, "stock-accessibility-reply-unverified")
        return b" ".join([str(len(items)).encode("ascii"), *items]), end
    raise WindowUnverified("stock-accessibility-reply-unverified")


class _DBusWire:
    """Direct persistent local Unix-socket D-Bus client for read-only AT-SPI calls."""

    def __init__(self, path, deadline):
        self._sock = None
        self._buf = bytearray()
        self._serial = 0
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        try:
            sock.setblocking(False)
            try:
                sock.connect(str(path))
            except BlockingIOError:
                remaining = deadline - monotonic()
                _require(remaining > 0, "stock-accessibility-read-timeout")
                _, writable, _ = select.select([], [sock], [], remaining)
                _require(bool(writable), "stock-accessibility-read-timeout")
                _require(
                    sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0,
                    "stock-accessibility-read-failed",
                )
            _, peer_uid, _ = _DBUS_CRED.unpack(
                sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _DBUS_CRED.size)
            )
            _require(
                peer_uid == os.getuid(), "stock-local-accessibility-bus-unverified"
            )
            self._sock = sock
            uid_hex = str(os.getuid()).encode("ascii").hex().encode("ascii")
            self._send_all(b"\x00AUTH EXTERNAL " + uid_hex + b"\r\n", deadline)
            line = self._recv_line(deadline)
            _require(
                line.startswith(b"OK ") and line.endswith(b"\r\n"),
                "stock-local-accessibility-bus-unverified",
            )
            self._send_all(b"BEGIN\r\n", deadline)
            self.call(
                _DBUS,
                "/org/freedesktop/DBus",
                _DBUS,
                "Hello",
                b"s",
                (),
                deadline,
            )
        except Exception:
            self.close()
            raise

    def close(self):
        sock, self._sock = self._sock, None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def _send_all(self, data, deadline):
        view = memoryview(data)
        sent = 0
        while sent < len(view):
            remaining = deadline - monotonic()
            _require(remaining > 0, "stock-accessibility-read-timeout")
            _, writable, _ = select.select([], [self._sock], [], remaining)
            _require(bool(writable), "stock-accessibility-read-timeout")
            try:
                n = self._sock.send(view[sent:])
            except BlockingIOError:
                continue
            _require(n > 0, "stock-accessibility-read-failed")
            sent += n

    def _fill(self, needed, deadline):
        while len(self._buf) < needed:
            remaining = deadline - monotonic()
            _require(remaining > 0, "stock-accessibility-read-timeout")
            readable, _, _ = select.select([self._sock], [], [], remaining)
            _require(bool(readable), "stock-accessibility-read-timeout")
            try:
                chunk = self._sock.recv(max(4096, needed - len(self._buf)))
            except BlockingIOError:
                continue
            _require(chunk, "stock-accessibility-read-failed")
            self._buf.extend(chunk)

    def _recv_exact(self, count, deadline):
        self._fill(count, deadline)
        out = bytes(self._buf[:count])
        del self._buf[:count]
        return out

    def _recv_line(self, deadline):
        while True:
            idx = self._buf.find(b"\r\n")
            if idx >= 0:
                out = bytes(self._buf[: idx + 2])
                del self._buf[: idx + 2]
                return out
            _require(len(self._buf) < 1024, "stock-local-accessibility-bus-unverified")
            self._fill(len(self._buf) + 1, deadline)

    def _encode_body(self, args):
        if not args:
            return "", b""
        arg_sig = args[0]
        values = args[1:]
        _require(len(arg_sig) == len(values), "stock-accessibility-read-failed")
        body = bytearray()
        for kind, val in zip(arg_sig, values, strict=True):
            if kind == "s":
                _dbus_put_str(body, val)
            elif kind == "u":
                _dbus_pad(body, 4)
                body.extend(struct.pack("<I", int(val)))
            elif kind == "i":
                _dbus_pad(body, 4)
                body.extend(struct.pack("<i", int(val)))
            else:
                raise WindowUnverified("stock-accessibility-read-failed")
        return arg_sig, bytes(body)

    def _build_call(self, dest, path, interface, member, args):
        self._serial += 1
        serial = self._serial
        arg_sig, body = self._encode_body(args)
        fields = bytearray()
        entries = [
            (1, "o", path),
            (2, "s", interface),
            (3, "s", member),
            (6, "s", dest),
        ]
        if arg_sig:
            entries.append((8, "g", arg_sig))
        for code, sig, val in entries:
            _dbus_pad(fields, 8)
            fields.append(code)
            _dbus_put_sig(fields, sig)
            if sig == "g":
                _dbus_put_sig(fields, val)
            else:
                _dbus_put_str(fields, val)
        # Flag 0x02 = NO_AUTO_START (matches busctl --auto-start=no).
        header = bytearray(
            struct.pack(
                "<BBBBIII", ord("l"), 1, 0x02, 1, len(body), serial, len(fields)
            )
        )
        header.extend(fields)
        _dbus_pad(header, 8)
        header.extend(body)
        return serial, bytes(header)

    def _read_message(self, deadline):
        fixed = self._recv_exact(16, deadline)
        endian_byte = fixed[0]
        _require(
            endian_byte in (ord("l"), ord("B")), "stock-accessibility-reply-unverified"
        )
        endian = "<" if endian_byte == ord("l") else ">"
        msg_type, _flags, proto, body_len, _serial, fields_len = struct.unpack_from(
            endian + "BBBIII", fixed, 1
        )
        _require(
            proto == 1 and body_len <= _DBUS_MAX_BODY and fields_len <= 16384,
            "stock-accessibility-reply-unverified",
        )
        pad = (8 - (fields_len % 8)) % 8
        fields_raw = self._recv_exact(fields_len + pad, deadline)[:fields_len]
        body = self._recv_exact(body_len, deadline) if body_len else b""
        reply_serial = None
        reply_sig = b""
        pos = 0
        while pos < fields_len:
            pos = _dbus_align(pos, 8)
            _require(pos < fields_len, "stock-accessibility-reply-unverified")
            code = fields_raw[pos]
            pos += 1
            vsig, pos = _dbus_get_sig(fields_raw, pos)
            if vsig in (b"s", b"o"):
                _, pos = _dbus_get_str(fields_raw, pos, endian)
            elif vsig == b"g":
                val, pos = _dbus_get_sig(fields_raw, pos)
                if code == 8:
                    reply_sig = val
            elif vsig == b"u":
                pos = _dbus_align(pos, 4)
                _require(pos + 4 <= fields_len, "stock-accessibility-reply-unverified")
                (val,) = struct.unpack_from(endian + "I", fields_raw, pos)
                pos += 4
                if code == 5:
                    reply_serial = val
            else:
                raise WindowUnverified("stock-accessibility-reply-unverified")
        return msg_type, reply_serial, reply_sig, body, endian

    def call(
        self,
        dest,
        path,
        interface,
        member,
        expected_sig,
        args,
        deadline,
        *,
        unwrap_variant=False,
    ):
        serial, frame = self._build_call(dest, path, interface, member, args)
        self._send_all(frame, deadline)
        while True:
            msg_type, reply_serial, reply_sig, body, endian = self._read_message(
                deadline
            )
            if msg_type == 4:  # SIGNAL
                continue
            if reply_serial != serial:
                continue
            _require(msg_type == 2, "stock-accessibility-read-failed")
            if unwrap_variant:
                _require(reply_sig == b"v", "stock-accessibility-reply-unverified")
                inner_sig, pos = _dbus_get_sig(body, 0)
                _require(
                    inner_sig == expected_sig, "stock-accessibility-reply-unverified"
                )
                terse, end = _dbus_format_terse(inner_sig, body, pos, endian)
                _require(end == len(body), "stock-accessibility-reply-unverified")
                return terse
            _require(reply_sig == expected_sig, "stock-accessibility-reply-unverified")
            terse, end = _dbus_format_terse(reply_sig, body, 0, endian)
            _require(end == len(body), "stock-accessibility-reply-unverified")
            return terse


class _Read:
    def __init__(self, path, document_url_attribute, deadline=float("inf")):
        self._path = path
        self.address = "unix:path=" + str(path)
        self.deadline = min(deadline, monotonic() + _SNAPSHOT_SECONDS)
        self.left = _CALLS
        self._document_url_attribute = document_url_attribute
        self._wire = None

    def close(self):
        wire, self._wire = self._wire, None
        if wire is not None:
            wire.close()

    def _query(self, operation, ref, interface, name, signature, *args):
        deadline = min(self.deadline, monotonic() + _CALL_SECONDS)
        self.left -= 1
        _require(
            self.left >= 0 and monotonic() < deadline, "stock-accessibility-read-limit"
        )
        if self._wire is None:
            self._wire = _DBusWire(self._path, deadline)
        if operation == "get-property":
            return self._wire.call(
                ref[0],
                ref[1],
                "org.freedesktop.DBus.Properties",
                "Get",
                signature,
                ("ss", interface, name),
                deadline,
                unwrap_variant=True,
            )
        _require(operation == "call", "stock-accessibility-read-failed")
        return self._wire.call(
            ref[0], ref[1], interface, name, signature, args, deadline
        )

    def children(self, ref):
        pieces = self._query("call", ref, _AX, "GetChildren", b"a(so)").split(b" ")
        size = _number(pieces[0])
        _require(
            size <= _CHILDREN and len(pieces) == 1 + 2 * size,
            "stock-accessibility-tree-unverified",
        )
        refs = [_reference(pieces[i : i + 2]) for i in range(1, len(pieces), 2)]
        _require(len(set(refs)) == size, "stock-accessibility-tree-unverified")
        return refs

    def parent(self, ref):
        body = self._query("get-property", ref, _AX, "Parent", b"(so)")
        return _reference(body.split(b" "))

    def at_point(self, ref, point):
        def query():
            return self._query(
                "call",
                ref,
                "org.a11y.atspi.Component",
                "GetAccessibleAtPoint",
                b"(so)",
                "iiu",
                str(point[0]),
                str(point[1]),
                "0",  # Screen coordinates.
            )

        body = query()
        try:
            hit = _reference(body.split(b" "))
        except WindowUnverified:
            if self._document_url_attribute != "DocURL":
                raise
            # Firefox's CacheTheWorld activates CacheDomain::Bounds
            # asynchronously on the first hit-test; re-read once warmed.
            hit = None
            for _ in range(5):
                if monotonic() >= self.deadline:
                    break
                sleep(0.05)
                try:
                    hit = _reference(query().split(b" "))
                    break
                except WindowUnverified:
                    continue
            if hit is None:
                raise
        # Chromium 157's CachingAsyncHitTest returns the document root itself
        # while dispatching an async Blink HitTest after DOM/scroll changes.
        if self._document_url_attribute == "URI" and hit == ref:
            for _ in range(5):
                if monotonic() >= self.deadline:
                    break
                sleep(0.05)
                hit = _reference(query().split(b" "))
                if hit != ref:
                    break
        # Chromium 157's async Blink HitTest can return a button's inner
        # static text label leaf on recheck; step up one level only when the
        # direct parent on the same bus peer is a push/toggle button.
        if (
            self._document_url_attribute == "URI"
            and hit[0] == ref[0]
            and self.role(hit) == "static"
        ):
            parent = self.parent(hit)
            if parent[0] == ref[0] and self.role(parent) in (
                "push button",
                "toggle button",
                "entry",
                "text",
            ):
                return parent
        return hit

    def extents(self, ref):
        def query():
            body = self._query(
                "call",
                ref,
                "org.a11y.atspi.Component",
                "GetExtents",
                b"(iiii)",
                "u",
                "0",
            )
            values = body.split(b" ")
            _require(
                len(values) == 4
                and all(re.fullmatch(rb"-?[0-9]{1,6}", v) for v in values),
                "stock-accessibility-geometry-unverified",
            )
            return tuple(map(int, values))

        rect = query()
        if rect == (0, 0, 0, 0) and self._document_url_attribute == "DocURL":
            for _ in range(5):
                if monotonic() >= self.deadline:
                    break
                sleep(0.05)
                rect = query()
                if rect != (0, 0, 0, 0):
                    break
        return rect

    def peer(self, method, name):
        return _number(
            self._query(
                "call", (_DBUS, "/org/freedesktop/DBus"), _DBUS, method, b"u", "s", name
            )
        )

    def bus_id(self):
        value = _text(
            self._query("call", (_DBUS, "/org/freedesktop/DBus"), _DBUS, "GetId", b"s")
        )
        _require(
            re.fullmatch(r"[a-f0-9]{32}", value),
            "stock-local-accessibility-bus-unverified",
        )
        return value

    def name(self, ref):
        return _text(self._query("get-property", ref, _AX, "Name", b"s"))

    def text(self, ref):
        try:
            raw_count = self._query(
                "get-property", ref, "org.a11y.atspi.Text", "CharacterCount", b"i"
            )
        except TypeError:
            raise WindowUnverified("stock-accessibility-text-unverified") from None
        _require(
            type(raw_count) is bytes
            and re.fullmatch(rb"[0-9]{1,4}", raw_count) is not None,
            "stock-accessibility-text-unverified",
        )
        count = int(raw_count)
        if count == 0:
            return ""
        _require(0 < count <= 512, "stock-accessibility-text-unverified")
        return _text(
            self._query(
                "call",
                ref,
                "org.a11y.atspi.Text",
                "GetText",
                b"s",
                "ii",
                "0",
                str(count),
            )
        )

    def role(self, ref):
        name = _text(self._query("call", ref, _AX, "GetRoleName", b"s"))
        return _ROLE_ALIASES.get(name, name)

    def markup(self, ref):
        attrs = _markup(self._query("call", ref, _AX, "GetAttributes", b"a{ss}"))
        if not attrs and self._document_url_attribute == "DocURL":
            # Firefox's CacheTheWorld activates CacheDomain::DOMNodeIDAndClass
            # asynchronously on the first GetAttributes call; re-read once warmed.
            for _ in range(5):
                if monotonic() >= self.deadline:
                    break
                sleep(0.05)
                attrs = _markup(
                    self._query("call", ref, _AX, "GetAttributes", b"a{ss}")
                )
                if attrs:
                    break
        return attrs

    def state(self, ref):
        data = self._query("call", ref, _AX, "GetState", b"au").split(b" ")
        _require(
            len(data) == 3 and data[0] == b"2", "stock-accessibility-state-unverified"
        )
        state = _number(data[1])
        _number(data[2])
        _require(
            not any(state & (1 << bit) for bit in (_DEFUNCT, _STALE)),
            "stock-accessibility-state-unverified",
        )
        return state

    def document_url(self, ref):
        return _text(
            self._query(
                "call",
                ref,
                _DOCUMENT,
                "GetAttributeValue",
                b"s",
                "s",
                self._document_url_attribute,
            )
        )


def _has(state, *bits):
    return all(state & (1 << bit) for bit in bits)


_Ref = tuple[str, str]  # Unique D-Bus name and accessible object path.


@dataclass(frozen=True, repr=False, slots=True)
class _WindowAnchors:
    bus_id: str
    app: _Ref
    frame: _Ref
    tab_list: _Ref
    tab: _Ref
    document: _Ref

    @property
    def chrome(self):
        return self.bus_id, self.app, self.frame, self.tab_list, self.tab


@dataclass(frozen=True, repr=False, slots=True)
class SendControl:
    """In-memory AT-SPI reference, not a gesture receipt or authority to act."""

    socket_path: Path
    bus_id: str
    document: _Ref
    button: _Ref


_MEMORY_SUFFIX = re.compile(
    r"(?: - Audio playing)?(?: - Memory usage - [0-9]+(?:\.[0-9]+)? [KMG]?B)?"
)


def _tab_matches(name, title):
    if name == title:
        return True
    return (
        isinstance(name, str)
        and name.startswith(title)
        and _MEMORY_SUFFIX.fullmatch(name[len(title) :]) is not None
    )


def _frame_active(read, state):
    if _has(state, _ACTIVE, _SHOWING, _VISIBLE) and not _has(state, _ICONIFIED):
        return True
    # Stock Chromium 157 / Brave 157 on Linux X11 exposes ENABLED/SENSITIVE/
    # SHOWING/VISIBLE on its top-level frame without ATK_STATE_ACTIVE; Xorg
    # focus is independently enforced by xorg_click_scope/x11_collect.
    return (
        read._document_url_attribute == "URI"
        and _has(state, _SHOWING, _VISIBLE, _ENABLED, _SENSITIVE)
        and not _has(state, _ICONIFIED)
    )


def _is_chromium_status_overlay(read, ref):
    """Identify Chromium's transient unnamed StatusBubbleViews/tooltip frame."""
    if read._document_url_attribute != "URI":
        return False
    try:
        if read.role(ref) != "frame" or read.name(ref) != "":
            return False
        _, _, _, height = read.extents(ref)
    except Exception:
        return False
    return 0 < height <= 40


def _app_frames(read, app, *, expected=1):
    frames = read.children(app)
    if (
        len(frames) > expected
        and getattr(read, "_document_url_attribute", None) == "URI"
    ):
        frames = tuple(
            ref for ref in frames if not _is_chromium_status_overlay(read, ref)
        )
    return frames


def _window(read, child, labels, expected_url):
    blank = expected_url == _BLANK_URL
    bus_id = read.bus_id()
    matches = [
        ref
        for ref in read.children((_REGISTRY, _ROOT))
        if read.peer("GetConnectionUnixProcessID", ref[0]) == child.pid
    ]
    _require(
        len(matches) == 1 and matches[0][1] == _ROOT, "stock-application-unverified"
    )
    app = matches[0]
    _require(
        read.peer("GetConnectionUnixUser", app[0]) == os.getuid()
        and read.role(app) == "application"
        and read.name(app) in labels[0],
        "stock-application-unverified",
    )
    frames = _app_frames(read, app, expected=1)
    _require(len(frames) == 1 and frames[0][0] == app[0], "stock-frame-unverified")
    frame = frames[0]
    _require(
        read.role(frame) == "frame" and (blank or read.name(frame) in labels[1]),
        "stock-frame-unverified",
    )
    state = read.state(frame)
    _require(_frame_active(read, state), "stock-frame-not-active")

    # Traverse only the browser chrome; never enter a page, native iframe or
    # foreign object tree. The one shown outer web document is identified below.
    todo = [(node, 1, False) for node in read.children(frame)]
    seen = {app, frame}
    lists, tabs, documents = [], [], []
    while todo:
        node, depth, in_tabs = todo.pop()
        _require(
            node[0] == app[0]
            and node not in seen
            and len(seen) < _NODES
            and depth <= _DEPTH,
            "stock-accessibility-tree-unverified",
        )
        seen.add(node)
        role = read.role(node)
        if blank and role in ("dialog", "alert", "file chooser"):
            _require(not _has(read.state(node), _SHOWING), "stock-browser-modal-shown")
        if role.startswith("document"):
            if role == "document web" and _has(read.state(node), _SHOWING, _VISIBLE):
                documents.append(node)
            continue
        if role == "page tab list":
            if read._document_url_attribute == "URI" and not _has(
                read.state(node), _SHOWING, _VISIBLE
            ):
                # Brave 157 keeps a hidden vertical-tab container beside the
                # visible strip. Keep in_tabs=False and still walk its children
                # so any hidden page tab inside it still fails closed below.
                pass
            else:
                lists.append(node)
                in_tabs = True
        elif role == "page tab":
            _require(in_tabs, "stock-tab-unverified")
            tabs.append(node)
            continue
        todo.extend((ref, depth + 1, in_tabs) for ref in read.children(node))
    _require(len(lists) == len(tabs) == 1, "stock-tab-unverified")
    tab_list, tab = lists[0], tabs[0]
    _require(
        _has(read.state(tab_list), _SHOWING, _VISIBLE)
        and _has(read.state(tab), _SELECTED, _SHOWING, _VISIBLE)
        and (blank or _tab_matches(read.name(tab), _STUDIO)),
        "stock-tab-unverified",
    )
    _require(
        len(documents) == 1
        and (blank or read.name(documents[0]) == _STUDIO)
        and read.document_url(documents[0]) == expected_url,
        "stock-current-document-unverified",
    )
    document = documents[0]
    # Reread the critical state at the end of the bounded chrome walk.
    state = read.state(frame)
    _require(
        _frame_active(read, state)
        and _has(read.state(tab_list), _SHOWING, _VISIBLE)
        and _has(read.state(tab), _SELECTED, _SHOWING, _VISIBLE)
        and _has(read.state(document), _SHOWING, _VISIBLE)
        and read.document_url(document) == expected_url
        and read.peer("GetConnectionUnixProcessID", app[0]) == child.pid,
        "stock-window-changed-during-read",
    )
    _require(bus_id == read.bus_id(), "stock-local-accessibility-bus-changed")
    return _WindowAnchors(bus_id, app, frame, tab_list, tab, document)


def _chat_send_path(read, document):
    """Find one shown Send in the fixed Chat branch, not in a generic tree walk."""
    seen = {document}

    def children(parent):
        for node in read.children(parent):
            # Foreign or repeated objects are never followed, even if they
            # purport to be structural elements inside this document.
            _require(
                node[0] == document[0] and node not in seen and len(seen) < _SEND_NODES,
                "stock-chat-tree-unverified",
            )
            seen.add(node)
            yield node, read.role(node)

    def structure(parent, tag, node_id=None):
        matches = []
        for node, role in children(parent):
            if role in _STRUCTURE:
                markup = read.markup(node)
                if markup.get("tag") == tag and (
                    node_id is None or markup.get("id") == node_id
                ):
                    matches.append(node)
        _require(
            len(matches) == 1 and _has(read.state(matches[0]), _SHOWING, _VISIBLE),
            "stock-chat-scope-unverified",
        )
        return matches[0]

    main = structure(document, "main")
    chat = structure(main, "section", "studio-chat")
    _require(read.name(chat) == "Chat", "stock-chat-scope-unverified")
    pending = [((main, chat), -1)]
    visible = []
    while pending:
        path, preceding = pending.pop()
        for node, role in children(path[-1]):
            if role == "push button":
                # Only read names/states on controls, not on editable text or
                # transcript content. Never ask for Accessible Text or Value.
                if read.name(node) in ("Send", " Send"):
                    state = read.state(node)
                    if _has(state, _SHOWING, _VISIBLE):
                        visible.append((*path, node))
            elif role in _STRUCTURE:
                markup = read.markup(node)
                if markup.get("tag") != "div":
                    continue
                for index, (key, value) in enumerate(_COMPOSER_DIVS):
                    if markup.get(key) == value:
                        _require(index > preceding, "stock-chat-tree-unverified")
                        if _has(read.state(node), _SHOWING, _VISIBLE):
                            # A browser can flatten the layout divs. The
                            # exposed subset must still match in source order.
                            pending.append(((*path, node), index))
                        break
    _require(len(visible) == 1, "stock-chat-send-not-unique")
    path = visible[0]
    markup = read.markup(path[-1])
    _require(
        markup.get("tag") == "button"
        and markup.get("class") == "send"
        and read.name(path[-1]) in ("Send", " Send"),
        "stock-chat-send-unverified",
    )
    _require(
        _has(read.state(path[-1]), _SHOWING, _VISIBLE, _ENABLED, _SENSITIVE),
        "stock-chat-send-not-enabled",
    )
    return path


@dataclass(frozen=True, repr=False, slots=True)
class MarkupStep:
    """One direct child in a source-reviewed transcript path."""

    tag: str
    roles: frozenset[str]
    id_or_class: tuple[str, str] | None = None
    may_flatten: bool = False


@dataclass(frozen=True, repr=False, slots=True)
class TranscriptLayout:
    """Source-reviewed AX shape; never construct it from observed page data.

    Title and rows are paths from the admitted native document (Chat uses its
    section). Rows must have ordered direct children. The final two paths lead
    from separate rows through distinct, mandatory first-step role markers to
    their plain-text bodies.
    """

    title: tuple[MarkupStep, ...]
    rows: tuple[MarkupStep, ...]
    user_body: tuple[MarkupStep, ...]
    assistant_body: tuple[MarkupStep, ...]


_MAIN = MarkupStep("main", _STRUCTURE)
_CHAT = MarkupStep("section", _STRUCTURE, ("id", "studio-chat"))
_FRAME_HOST = MarkupStep("div", _STRUCTURE, ("id", "studio-frame"))
_ORIGINAL_FRAME = MarkupStep("iframe", frozenset({"internal frame", "embedded"}))
# Exact DOM literals from the manifest-checked stock 2.4.1 assets. These are
# required if exposed; missing/flattened structural markers are unavailable.
# route-C828EcrQ.js QF is the ready session dock, not the preparing dock LB.
_ORIGINAL_DOCK_CLASSES = frozenset(
    (
        "w-full shrink-0 flex flex-col justify-center items-center pb-3 pointer-events-none",
        "relative z-[70] flex h-0 shrink-0 flex-col justify-end",
    )
)
_ORIGINAL_DOCK = MarkupStep(
    "div",
    _STRUCTURE,
    ("class", _ORIGINAL_DOCK_CLASSES),
)
# dropzone-B3eq3GUn.js du -> toolbar -> uu -> td (normal only) and nd (Send).
_ORIGINAL_FORM_BASE = (
    "group/composer relative w-full overflow-clip rounded-xl bg-v2-background-bg-base"
)
_ORIGINAL_FORM_CLASSES = frozenset(
    (
        _ORIGINAL_FORM_BASE,
        _ORIGINAL_FORM_BASE + " shadow-[var(--v2-elevation-raised)]",
        _ORIGINAL_FORM_BASE + " flex flex-col",
        _ORIGINAL_FORM_BASE + " shadow-[var(--v2-elevation-raised)] flex flex-col",
    )
)
_ORIGINAL_FORM = MarkupStep(
    "form",
    _STRUCTURE | {"form"},
    ("class", _ORIGINAL_FORM_CLASSES),
)


def _step_matches(step, markup):
    if step.id_or_class is None:
        return True
    key, expected = step.id_or_class
    actual = markup.get(key)
    if type(expected) is frozenset:
        return actual in expected
    return actual == expected


_ORIGINAL_TOOLBAR = MarkupStep(
    "div", _STRUCTURE, ("class", "flex h-11 shrink-0 items-center px-2")
)
_ORIGINAL_ACTIONS = "flex shrink-0 items-center"
_ORIGINAL_ALTERNATE = "me-3 gap-1.5 px-1.5 ![font-weight:530]"
_ORIGINAL_SEND = "size-7 rounded-md p-[6px]"
_ORIGINAL_SEND_DEPTH = 24
_ORIGINAL_SEND_UNVERIFIED = "stock-original-send-structure-unverified"
_CHAT_MOUNT = MarkupStep("div", _STRUCTURE, ("id", "workspace-studio-transcript"), True)
_CHAT_SECTION = MarkupStep("section", _STRUCTURE)
_CHAT_LAYOUT = TranscriptLayout(
    title=(
        _CHAT_MOUNT,
        _CHAT_SECTION,
        MarkupStep("header", _STRUCTURE, ("class", "chat-head"), True),
        MarkupStep("div", _STRUCTURE, may_flatten=True),
        MarkupStep(
            "h2", frozenset({"heading"}), ("id", "workspace-studio-transcript-title")
        ),
    ),
    rows=(
        _CHAT_MOUNT,
        _CHAT_SECTION,
        MarkupStep("div", _STRUCTURE, ("class", "chat-body"), True),
        MarkupStep("ol", frozenset({"list"}), ("class", "transcript")),
    ),
    user_body=(
        MarkupStep("article", frozenset({"article"}), ("class", "message you")),
        MarkupStep("p", frozenset({"paragraph"})),
    ),
    assistant_body=(
        MarkupStep("article", frozenset({"article"}), ("class", "message")),
        MarkupStep("p", frozenset({"paragraph"})),
    ),
)
_READ_ONLY_ROLES = _STRUCTURE | {"heading", "list", "list item", "article", "paragraph"}
_ROW_ROLES = _STRUCTURE | {"list item", "article"}
_TRANSCRIPT_TAGS = {
    "main",
    "section",
    "header",
    "div",
    "h1",
    "h2",
    "h3",
    "ol",
    "ul",
    "li",
    "article",
    "p",
}


def _reviewed_layout(layout):
    """Reject open-ended selectors and any path that could name an editor."""
    if type(layout) is not TranscriptLayout:
        return False
    for path in (layout.title, layout.rows, layout.user_body, layout.assistant_body):
        if type(path) is not tuple or not 1 <= len(path) <= 8:
            return False
        for step in path:
            if (
                type(step) is not MarkupStep
                or type(step.tag) is not str
                or step.tag not in _TRANSCRIPT_TAGS
                or type(step.roles) is not frozenset
                or not step.roles
                or not step.roles <= _READ_ONLY_ROLES
                or type(step.may_flatten) is not bool
                or (
                    step.id_or_class is not None
                    and (
                        type(step.id_or_class) is not tuple
                        or len(step.id_or_class) != 2
                        or type(step.id_or_class[0]) is not str
                        or step.id_or_class[0] not in ("id", "class")
                        or type(step.id_or_class[1]) is not str
                        or not 1 <= len(step.id_or_class[1]) <= 192
                        or not step.id_or_class[1].isprintable()
                    )
                )
            ):
                return False
        if path[-1].may_flatten:
            return False
    user, assistant = layout.user_body[0], layout.assistant_body[0]
    return (
        layout.title[-1].roles == {"heading"}
        and layout.rows[-1].id_or_class is not None
        and user.id_or_class is not None
        and assistant.id_or_class is not None
        and user.id_or_class != assistant.id_or_class
        and not user.may_flatten
        and not assistant.may_flatten
    )


def _shown(read, node):
    state = read.state(node)
    _require(not _has(state, _EDITABLE), "stock-transcript-editable-node")
    return _has(state, _SHOWING, _VISIBLE)


class _TurnTree:
    def __init__(self, read, document):
        self.read = read
        self.bus = document[0]
        self.seen = {document}
        self.branches = {}

    def children(self, parent):
        if parent not in self.branches:
            refs = self.read.children(parent)
            _require(
                len(self.seen) + len(refs) <= _TURN_NODES
                and all(node[0] == self.bus and node not in self.seen for node in refs),
                "stock-transcript-tree-unverified",
            )
            self.seen.update(refs)
            self.branches[parent] = tuple((ref, self.read.role(ref)) for ref in refs)
        return self.branches[parent]

    def locate(self, parent, step):
        matches = []
        for node, role in self.children(parent):
            if role in step.roles:
                markup = self.read.markup(node)
                if markup.get("tag") == step.tag and _step_matches(step, markup):
                    matches.append(node)
        _require(len(matches) <= 1, "stock-transcript-scope-unverified")
        return matches[0] if matches else None

    def path(self, parent, steps):
        path = [parent]
        for step in steps:
            node = self.locate(path[-1], step)
            if node is None and step.may_flatten:
                continue
            _require(
                node is not None and _shown(self.read, node),
                "stock-transcript-scope-unverified",
            )
            path.append(node)
        return tuple(path)

    def has_body(self, node):
        if self.children(node):
            return True
        if getattr(self.read, "_document_url_attribute", None) == "DocURL":
            try:
                return bool(self.read.text(node))
            except WindowUnverified:
                return False
        return False

    def body(self, path, expected):
        children = self.children(path[-1])
        if (
            not children
            and getattr(self.read, "_document_url_attribute", None) == "DocURL"
        ):
            node = path[-1]
            _require(_shown(self.read, node), "stock-transcript-body-unverified")
            observed = self.read.text(node)
            if not observed:
                for _ in range(3):
                    if monotonic() >= self.read.deadline:
                        break
                    sleep(0.05)
                    observed = self.read.text(node)
                    if observed:
                        break
            _require(bool(observed), "stock-transcript-body-unverified")
            return path, _digest(observed) if observed == expected else None
        _require(len(children) == 1, "stock-transcript-body-unverified")
        leaf, role = children[0]
        _require(
            role in ("static", "text")
            and _shown(self.read, leaf)
            and not self.children(leaf),
            "stock-transcript-body-unverified",
        )
        observed = self.read.name(leaf)
        _require(bool(observed), "stock-transcript-body-unverified")
        return (*path, leaf), _digest(observed) if observed == expected else None


def _digest(text):
    return sha256(text.encode("utf-8")).hexdigest()


def _fixture_line(value):
    return (
        type(value) is str
        and value.startswith("Synthetic ")
        and len(value) <= 256
        and value.isprintable()
        and value == value.strip()
        and len(value.encode("utf-8")) <= 256
    )


def _original_document(tree, frame_host, url):
    read = tree.read
    # The first-party host contains exactly the one iframe it mounted.
    _require(len(tree.children(frame_host)) == 1, "stock-original-frame-unverified")
    frame = tree.path(frame_host, (_ORIGINAL_FRAME,))[-1]
    _require(read.name(frame) == "Original OpenCode", "stock-original-frame-unverified")
    children = tree.children(frame)
    _require(len(children) == 1, "stock-original-document-unverified")
    document, role = children[0]
    _require(
        role == "document web"
        and _shown(read, document)
        and read.document_url(document) == url,
        "stock-original-document-unverified",
    )
    return frame, document


def _studio_view_path(tree, document, original_url):
    """Return the exact shown branch from the bound outer document."""
    read = tree.read
    path = tree.path(document, (_MAIN,))
    main = path[-1]
    chat, frame_host = tree.locate(main, _CHAT), tree.locate(main, _FRAME_HOST)
    chat_shown = chat is not None and _shown(read, chat)
    # A shown frame flattened directly under main cannot establish the expected
    # ancestry and makes either view ambiguous.
    direct_frame = tree.locate(main, _ORIGINAL_FRAME)
    _require(
        direct_frame is None or not _shown(read, direct_frame),
        "stock-original-frame-unverified",
    )
    frame_shown = frame_host is not None and _shown(read, frame_host)
    if original_url is None:
        _require(
            chat_shown and not frame_shown and read.name(chat) == "Chat",
            "stock-chat-view-unverified",
        )
        return (*path, chat)
    _require(frame_shown and not chat_shown, "stock-original-view-unverified")
    return (*path, frame_host, *_original_document(tree, frame_host, original_url))


def _original_session_url(manager_url, native_origin, root):
    manager = _MANAGER_URL.fullmatch(manager_url)
    native = (
        _NATIVE_ORIGIN.fullmatch(native_origin) if type(native_origin) is str else None
    )
    if (
        manager is None
        or native is None
        or native[1] != manager[1]
        or native[2] == manager[2]
        or int(native[2]) > 65535
        or type(root) is not str
        or _SESSION_ID.fullmatch(root) is None
    ):
        return None
    key = urlsafe_b64encode(native_origin.encode("ascii")).rstrip(b"=").decode("ascii")
    return f"{native_origin}/server/{key}/session/{root}"


def _original_button(tree, node, role, css_class):
    read = tree.read
    path = (node,)
    if role in _STRUCTURE:
        # tooltip--HUhoILt.js wraps just its button in an unclassed div when
        # active. The inactive tooltip and an AX-flattened tooltip are direct.
        _require(
            read.markup(node) == {"tag": "div"} and _shown(read, node),
            _ORIGINAL_SEND_UNVERIFIED,
        )
        children = tree.children(node)
        _require(len(children) == 1, _ORIGINAL_SEND_UNVERIFIED)
        node, role = children[0]
        path = (*path, node)
    _require(
        role == "push button"
        and read.markup(node) == {"tag": "button", "class": css_class},
        _ORIGINAL_SEND_UNVERIFIED,
    )
    state = read.state(node)
    _require(
        _has(state, _SHOWING, _VISIBLE, _ENABLED, _SENSITIVE)
        and not _has(state, _EDITABLE),
        _ORIGINAL_SEND_UNVERIFIED,
    )
    return path


def _original_send_path(read, outer, url, point):
    tree = _TurnTree(read, outer)
    view = _studio_view_path(tree, outer, url)
    document = view[-1]
    target = read.at_point(document, point)
    # Follow only the single proposed hit's parents. No search of rendered
    # labels, transcripts, or unrelated native branches for a replacement.
    reverse_path = []
    node = target
    while node != document:
        _require(
            node[0] == document[0]
            and node not in reverse_path
            and len(reverse_path) < _ORIGINAL_SEND_DEPTH,
            _ORIGINAL_SEND_UNVERIFIED,
        )
        reverse_path.append(node)
        node = read.parent(node)
    path = (document, *reversed(reverse_path))
    for parent, child in zip(path[:-1], path[1:], strict=True):
        _require(child in read.children(parent), _ORIGINAL_SEND_UNVERIFIED)
    scopes = []
    for i, node in enumerate(path[1:-1], 1):
        role = read.role(node)
        _require(
            role in _STRUCTURE | {"form", "scroll pane"} and _shown(read, node),
            _ORIGINAL_SEND_UNVERIFIED,
        )
        markup = read.markup(node)
        _require(
            markup.get("tag") in ("div", "main", "section", "form"),
            _ORIGINAL_SEND_UNVERIFIED,
        )
        for marker in (_ORIGINAL_DOCK, _ORIGINAL_FORM):
            if markup.get("tag") == marker.tag and _step_matches(marker, markup):
                _require(
                    tree.locate(path[i - 1], marker) == node, _ORIGINAL_SEND_UNVERIFIED
                )
                scopes.append((marker, i))
    _require(
        tuple(marker for marker, _ in scopes) == (_ORIGINAL_DOCK, _ORIGINAL_FORM),
        _ORIGINAL_SEND_UNVERIFIED,
    )
    form_index = scopes[-1][1]
    form = path[form_index]
    if form_index + 3 < len(path):
        toolbar, actions = path[form_index + 1 : form_index + 3]
        toolbar_children = tree.children(toolbar)
        _require(
            tree.locate(form, _ORIGINAL_TOOLBAR) == toolbar
            and toolbar_children
            and toolbar_children[-1][0] == actions
            and read.markup(actions) == {"tag": "div", "class": _ORIGINAL_ACTIONS},
            _ORIGINAL_SEND_UNVERIFIED,
        )
        controls = tree.children(actions)
        _require(len(controls) in (1, 2), "stock-original-send-normal-mode-unverified")
        if len(controls) == 2:
            # Busy normal mode: td inserts the alternate-delivery button before Send.
            # Shell mode's Exit-shell sibling has a different class and is rejected.
            normal = _original_button(tree, *controls[0], _ORIGINAL_ALTERNATE)
            send = _original_button(tree, *controls[1], _ORIGINAL_SEND)
        else:
            # Idle normal mode: td renders nothing, leaving only Send in actions.
            # Positively prove normal mode via the left toolbar's "Add images and
            # files" button, which dropzone marks aria-hidden/inert in shell mode.
            send = _original_button(tree, *controls[0], _ORIGINAL_SEND)
            normal = None
            if len(toolbar_children) >= 2:
                todo = [toolbar_children[0][0]]
                seen = {toolbar_children[0][0]}
                while todo and len(seen) < 24:
                    cur = todo.pop()
                    if (
                        read.role(cur) == "push button"
                        and read.name(cur) == "Add images and files"
                        and _has(
                            read.state(cur), _SHOWING, _VISIBLE, _ENABLED, _SENSITIVE
                        )
                    ):
                        normal = (cur,)
                        break
                    for child, _ in tree.children(cur):
                        if child not in seen:
                            seen.add(child)
                            todo.append(child)
            _require(normal is not None, "stock-original-send-normal-mode-unverified")
        _require(
            send == path[form_index + 3 :] and read.name(target) == "Send",
            _ORIGINAL_SEND_UNVERIFIED,
        )
    else:
        # Blink prunes layout-only toolbar/actions wrapper <div>s inside the
        # composer <form>, exposing Send (or its active unclassed tooltip
        # wrapper <div>) directly under <form>.
        _require(
            len(path) in (form_index + 2, form_index + 3), _ORIGINAL_SEND_UNVERIFIED
        )
        form_children = tree.children(form)
        slot_node = path[form_index + 1]
        _require(
            form_children and form_children[-1][0] == slot_node,
            _ORIGINAL_SEND_UNVERIFIED,
        )
        send = _original_button(tree, slot_node, read.role(slot_node), _ORIGINAL_SEND)
        normal = None
        todo = [child for child, _ in form_children[:-1]]
        seen = set(todo)
        while todo and len(seen) < 48:
            cur = todo.pop()
            if read.role(cur) == "push button":
                nm = read.name(cur)
                _require(
                    nm != "Exit shell",
                    "stock-original-send-normal-mode-unverified",
                )
                if nm == "Add images and files" and _has(
                    read.state(cur), _SHOWING, _VISIBLE, _ENABLED, _SENSITIVE
                ):
                    normal = (cur,)
            for child, _ in tree.children(cur):
                if child not in seen:
                    seen.add(child)
                    todo.append(child)
        _require(normal is not None, "stock-original-send-normal-mode-unverified")
        _require(
            send == path[form_index + 1 :] and read.name(target) == "Send",
            _ORIGINAL_SEND_UNVERIFIED,
        )
    _require(
        _studio_view_path(_TurnTree(read, outer), outer, url) == view,
        "stock-original-send-binding-changed",
    )
    return view, path, normal


def _rendered_turn(
    read, document, original_url, layout, seed_title, prompt_index, prompt, reply
):
    tree = _TurnTree(read, document)
    view = _studio_view_path(tree, document, original_url)
    scope = view[-1]
    title = tree.path(scope, layout.title)
    _require(read.name(title[-1]) == seed_title, "stock-transcript-seed-unverified")
    rows = tree.path(scope, layout.rows)
    if original_url is None:
        _require(
            read.name(rows[-1]) == "Conversation messages", "stock-chat-list-unverified"
        )
    children = tree.children(rows[-1])
    _require(
        prompt_index + 1 < len(children) <= _TURN_ROWS,
        "stock-transcript-rows-unverified",
    )
    user_row, user_role = children[prompt_index]
    assistant_row, assistant_role = children[prompt_index + 1]
    roles = {"list item"} if original_url is None else _ROW_ROLES
    _require(
        user_role in roles
        and assistant_role in roles
        and _shown(read, user_row)
        and _shown(read, assistant_row)
        and tree.locate(user_row, layout.assistant_body[0]) is None
        and tree.locate(assistant_row, layout.user_body[0]) is None,
        "stock-transcript-rows-unverified",
    )
    user = tree.path(user_row, layout.user_body)
    assistant = tree.path(assistant_row, layout.assistant_body)
    user, prompt_sha = tree.body(user, prompt)
    assistant, reply_sha = tree.body(assistant, reply)
    return (view, title, rows, user, assistant), (prompt_sha, reply_sha)


class _WindowBinding:
    def __init__(self, child, browser, url, bus, *, deadline=float("inf")):
        self._child, self._url, self._bus = child, url, bus
        self._document_url_attribute, self._labels = _BROWSERS[browser]
        self._anchors = self._sample(deadline=deadline)

    @contextmanager
    def _pinned_read(self, *, deadline=float("inf")):
        try:
            _require(self._child is not None, "stock-window-binding-closed")
            _require(monotonic() < deadline, "stock-accessibility-read-timeout")
            _require(
                _socket_path() == self._bus, "stock-local-accessibility-bus-changed"
            )
            self._child.check()
            reader = _Read(self._bus[0], self._document_url_attribute, deadline)
            try:
                yield reader
            finally:
                reader.close()
            _require(
                _socket_path() == self._bus, "stock-local-accessibility-bus-changed"
            )
            self._child.check()
            _require(monotonic() < deadline, "stock-accessibility-read-timeout")
        except (OSError, ValueError, subprocess.SubprocessError):
            raise WindowUnverified("stock-accessibility-sample-unverified") from None

    def _sample(self, *, deadline=float("inf")):
        with self._pinned_read(deadline=deadline) as read:
            return _window(read, self._child, self._labels, self._url)

    def recheck(self, *, deadline=float("inf")):
        """Repeat the single-tab proof against the original AX anchors."""
        try:
            _require(
                self._sample(deadline=deadline) == self._anchors,
                "stock-window-binding-changed",
            )
        except WindowUnverified:
            self._child = None
            raise

    @contextmanager
    def _observation(self, *, deadline=float("inf")):
        # A selected pinned tab can remain selected while another tab opens.
        # Rewalk chrome on both sides, with the usual per-read bounds separate
        # from the document query. A failed view read still gets the final check.
        self.recheck(deadline=deadline)
        try:
            with self._pinned_read(deadline=deadline) as read:
                _require(
                    read.bus_id() == self._anchors.bus_id,
                    "stock-local-accessibility-bus-changed",
                )
                yield read
        finally:
            self.recheck(deadline=deadline)

    def observe_rendered_turn(
        self,
        view,
        *,
        owner_tab_sha256,
        root,
        seed_title,
        prompt_index,
        prompt,
        reply,
        native_origin=None,
        native_layout=None,
        deadline=float("inf"),
    ):
        """Check already-shown fixture rows; never switch, refresh or focus a view.

        The pinned driver supplies the same pre-bound owner/tab digest and exact
        root as for input, a unique title seeded for that root, and the known
        adjacent prompt/reply positions and text, all independently of browser
        content. Original requires a separately reviewed stock AX layout from
        fixture code and the owner's pre-bound native sibling origin.
        """
        _require(
            type(view) is str
            and view in ("chat", "original_open_code")
            and type(owner_tab_sha256) is str
            and _SHA.fullmatch(owner_tab_sha256) is not None
            and type(root) is str
            and _SESSION_ID.fullmatch(root) is not None
            and type(prompt_index) is int
            and 0 <= prompt_index < _TURN_ROWS - 1
            and all(_fixture_line(text) for text in (seed_title, prompt, reply))
            and len({seed_title, prompt, reply}) == 3,
            "stock-transcript-expectation-unverified",
        )
        original_url, layout = None, _CHAT_LAYOUT
        if view == "original_open_code":
            original_url = _original_session_url(self._url, native_origin, root)
            if original_url is None or not _reviewed_layout(native_layout):
                return None
            layout = native_layout

        samples = []
        for _ in range(2):
            with self._observation(deadline=deadline) as read:
                try:
                    samples.append(
                        _rendered_turn(
                            read,
                            self._anchors.document,
                            original_url,
                            layout,
                            seed_title,
                            prompt_index,
                            prompt,
                            reply,
                        )
                    )
                except WindowUnverified:
                    return None
        if samples[0] != samples[1]:
            return None
        prompt_sha, reply_sha = samples[0][1]
        if prompt_sha is None or reply_sha is None:
            return False
        return {
            "owner_tab_sha256": owner_tab_sha256,
            "root_sha256": _digest(root),
            "prompt_sha256": prompt_sha,
            "reply_sha256": reply_sha,
        }

    def acquire_send_control(self, *, deadline=float("inf")):
        """Return the repeatedly observed first-party Send endpoint; never invoke it."""
        try:
            anchors = self._anchors
            with self._observation(deadline=deadline) as read:
                path = _chat_send_path(read, anchors.document)
            with self._observation(deadline=deadline) as read:
                _require(
                    _chat_send_path(read, anchors.document) == path,
                    "stock-chat-send-binding-changed",
                )
            return SendControl(self._bus[0], anchors.bus_id, anchors.document, path[-1])
        except WindowUnverified:
            self._child = None
            raise


class _ExistingTab:
    def __init__(self, child, browser, manager_url, bus, deadline):
        self._child, self._browser, self._url = child, browser, manager_url
        self._bus, self._deadline = bus, deadline
        self._blank = _WindowBinding(child, browser, _BLANK_URL, bus, deadline=deadline)
        self._manager = None
        self._armed = self._spent = False

    def arm_navigation(self):
        """Repeat the blank-tab proof immediately before separate GUI input."""
        try:
            _require(
                self._child is not None and not (self._armed or self._spent),
                "stock-tab-navigation-unavailable",
            )
            self._blank.recheck(deadline=self._deadline)
            self._armed = True
        except WindowUnverified:
            self._close()
            raise

    def manager_ready(self):
        """Read only the original tab's two admitted URL states after manual open."""
        _require(
            self._child is not None
            and self._armed
            and not self._spent
            and monotonic() < self._deadline,
            "stock-tab-navigation-unavailable",
        )
        # The current page may still be blank or loading. Accept only the
        # one verified manager document with the original chrome; final
        # bind_manager repeats this after spending the one navigation slot.
        with self._blank._pinned_read(deadline=self._deadline) as read:
            try:
                seen = _window(read, self._child, self._blank._labels, self._url)
            except WindowUnverified:
                return False
        _require(
            seen.chrome == self._blank._anchors.chrome
            and seen.document != self._blank._anchors.document,
            "stock-tab-navigation-changed",
        )
        return True

    def bind_manager(self):
        """Observe the settled manager in that tab once, after owner acknowledgement."""
        try:
            _require(
                self._child is not None and self._armed and not self._spent,
                "stock-tab-navigation-unavailable",
            )
            self._spent = True
            self._manager = _WindowBinding(
                self._child,
                self._browser,
                self._url,
                self._bus,
                deadline=self._deadline,
            )
            before, after = self._blank._anchors, self._manager._anchors
            _require(
                before.chrome == after.chrome and before.document != after.document,
                "stock-tab-navigation-changed",
            )
            return self._manager
        except WindowUnverified:
            self._close()
            raise

    def qualify_original_send(self, *, native_origin, root, point, deadline):
        """Check the source-reviewed candidate on an already approved tab.

        The fixture supplies the pinned stock 2.4.1 instance's sibling origin,
        root and a previously selected screen point independently of these
        reads. A normal return only means two scoped AX samples agreed. It
        returns the pinned structural target for an independently reviewed
        operator attempt. It grants no input or acceptance authority.
        """
        binding = self._manager
        url = _original_session_url(self._url, native_origin, root)
        _require(
            binding is not None
            and binding._child is not None
            and url is not None
            and type(point) is tuple
            and len(point) == 2
            and all(type(value) is int and 0 <= value <= 32767 for value in point)
            and type(deadline) in (float, int)
            and monotonic() < deadline < float("inf"),
            "stock-original-send-qualification-unavailable",
        )
        document = binding._anchors.document
        with binding._observation(deadline=deadline) as read:
            first = _original_send_path(read, document, url, point)
        with binding._observation(deadline=deadline) as read:
            _require(
                _original_send_path(read, document, url, point) == first,
                "stock-original-send-binding-changed",
            )
        return first

    def original_send_remains(self, target, *, native_origin, root, deadline):
        """After Send, keep the same visible native iframe and document."""
        binding = self._manager
        url = _original_session_url(self._url, native_origin, root)
        _require(binding is not None and url is not None, _ORIGINAL_SEND_UNVERIFIED)
        outer = binding._anchors.document
        with binding._observation(deadline=deadline) as read:
            view = _studio_view_path(_TurnTree(read, outer), outer, url)
            _require(view == target[0], "stock-original-send-binding-changed")

    def _close(self):
        self._child = self._blank._child = None
        if self._manager is not None:
            self._manager._child = None


@contextmanager
def _admit_window(browser, process, admitted_elf, expected_url, *, operand_free=False):
    match = _MANAGER_URL.fullmatch(expected_url) if type(expected_url) is str else None
    _require(
        os.getuid() == os.geteuid() != 0
        and type(browser) is str
        and browser in _BROWSERS
        and type(process) is subprocess.Popen
        and type(process.args) in (tuple, list)
        and process.args
        and (not operand_free or len(process.args) == 1)
        and isinstance(admitted_elf, Path)
        and match is not None
        and int(match[2]) <= 65535
        and hasattr(os, "pidfd_open")
        and hasattr(os, "P_PIDFD")
        and hasattr(os, "O_PATH"),
        "stock-window-admission-unverified",
    )
    with _launch_files(browser, process.args[0], admitted_elf) as launch:
        with _owned_window_input(process, admitted_elf, launch) as owned:
            yield owned


@contextmanager
def bind_window(browser, process, admitted_elf, *, expected_url):
    """Bind the driver's already-launched direct child and settled manager tab.

    The frozen driver must supply its real Popen, the already hash-verified stock
    executable from the admission, and the planned fragment-free manager URL
    from the original owner, never from browser output. Hold this context across
    a separate observation and recheck afterward; this is not an atomic grant.
    """
    with _admit_window(browser, process, admitted_elf, expected_url) as (child, bus):
        binding = _WindowBinding(child, browser, expected_url, bus)
        try:
            yield binding
        finally:
            binding._child = None


@contextmanager
def bind_existing_tab(browser, process, admitted_elf, *, expected_url, deadline):
    """Bracket external GUI navigation from one existing about:blank tab.

    StockBrowser owns the hash-verified launch and one attempt per child. The
    caller prepares the blank tab through the normal browser UI and owns input,
    browser focus and owner acknowledgement. This reader never receives the
    one-use invitation, dispatches input, or exposes a pre-navigation URL or
    title. It compares sampled AX references; it cannot certify input, occlusion
    or continuous tab/focus identity.
    """
    now = monotonic()
    _require(
        type(deadline) in (int, float) and now < deadline < float("inf"),
        "stock-tab-navigation-unavailable",
    )
    with _admit_window(
        browser, process, admitted_elf, expected_url, operand_free=True
    ) as (child, bus):
        tab = _ExistingTab(
            child, browser, expected_url, bus, min(deadline, now + _NAVIGATION_SECONDS)
        )
        try:
            yield tab
        finally:
            tab._close()


@contextmanager
def _owned_window_input(process, binary, launch=()):
    exe = pidfd = None
    try:
        try:
            _safe_system_file(_BUSCTL)
            _safe_system_file(binary)
            exe = os.open(binary, os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
            pidfd = os.pidfd_open(process.pid)
            child = _Owned(process, binary, exe, pidfd, launch)
            bus = _socket_path()
            child.check()
        except OSError:
            raise WindowUnverified("stock-window-admission-unverified") from None
        yield child, bus
    finally:
        for fd in (pidfd, exe):
            if fd is not None:
                os.close(fd)

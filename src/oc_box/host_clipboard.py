"""Host clipboard images/file references, read only on a host input gesture.

Preflight discovers a local helper without reading the clipboard. PNG signature
checks identify a format only; they do not decode or sanitize image content.
"""

import os
import select
import shutil
import stat
import struct
import subprocess
import time
import zlib

MAX_BYTES = 8 * 1024 * 1024
MAX_METADATA_BYTES = 16384
MAX_TARGETS = 128
FILE_TYPES = ("text/uri-list", "x-special/gnome-copied-files")
READ_TIMEOUT = 2.0
REAP_TIMEOUT = 0.25
_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_BMP_FILE = struct.Struct("<2sIHHI")
_BMP_INFO = struct.Struct("<IiiHHIIiiII")
_BMP_MASKS = struct.Struct("<III")
_BITMAP_ERROR = "Host clipboard bitmap is unsupported or invalid."
_TRUSTED_PATH = "/usr/bin:/bin"
_DESKTOP_ENV = frozenset(
    (
        "HOME",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "XAUTHORITY",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
    )
)


class ClipboardError(ValueError):
    """Fixed messages only, never clipboard data, helper errors or paths."""


def missing_helper(helper):
    # These host package names are shared by all seven supported distros.
    # Guidance only: no package manager or clipboard helper is executed.
    package = "wl-clipboard" if helper == "wl-paste" else "xclip"
    return ClipboardError(
        f"Host clipboard utility '{helper}' is missing or unavailable on PATH. "
        f"Install the '{package}' package on the host, not inside oc-box."
    )


def _trusted_exec(path):
    try:
        info = os.stat(path)
        return (
            stat.S_ISREG(info.st_mode)
            and info.st_uid == 0
            and not info.st_mode & 0o022
            and os.access(path, os.X_OK)
        )
    except OSError:
        return False


def preflight(*, allow_bitmap=False) -> "Reader":
    """Discover the selected desktop helper; never execute it or read data."""
    if "WAYLAND_DISPLAY" in os.environ:
        helper, arguments = "wl-paste", ("--no-newline", "--type", "image/png")
    elif os.environ.get("DISPLAY"):
        helper, arguments = (
            "xclip",
            ("-selection", "clipboard", "-target", "image/png", "-out"),
        )
    else:
        raise ClipboardError("Host clipboard requires a desktop session.")
    try:
        executable = shutil.which(helper, path=_TRUSTED_PATH)
        if executable is None:
            raise missing_helper(helper)
        executable = os.path.abspath(executable)
        if not _trusted_exec(executable):
            raise missing_helper(helper)
        command = (executable, *arguments)
        environment = {
            key: value for key, value in os.environ.items() if key in _DESKTOP_ENV
        }
        environment["PATH"] = _TRUSTED_PATH
        return Reader(command, environment, helper=helper, allow_bitmap=allow_bitmap)
    except ClipboardError:
        raise
    except (OSError, ValueError):
        raise missing_helper(helper) from None


def _reap(process):
    """Bounded cleanup of this helper only; return verified reaping."""
    try:
        if process.poll() is None:
            process.kill()
    except OSError:
        pass
    verified = False
    try:
        verified = type(process.wait(timeout=REAP_TIMEOUT)) is int
    except (OSError, subprocess.SubprocessError):
        pass
    if process.stdout is not None:
        try:
            process.stdout.close()
        except OSError:
            pass
    return verified


def _bitmap_to_png(data):
    """Convert bounded WSLg RGB bitmaps without passing native headers onward."""
    if __package__:
        from .file_preview_png import MAX_DIMENSION, MAX_PIXELS, _chunk
    else:
        from file_preview_png import MAX_DIMENSION, MAX_PIXELS, _chunk

    info_end = _BMP_FILE.size + _BMP_INFO.size
    if not info_end <= len(data) <= MAX_BYTES:
        raise ClipboardError(_BITMAP_ERROR)
    signature, size, reserved1, reserved2, offset = _BMP_FILE.unpack_from(data)
    header, width, height, planes, depth, compression, image_size, _, _, colors, _ = (
        _BMP_INFO.unpack_from(data, _BMP_FILE.size)
    )
    if (
        signature != b"BM"
        or size != len(data)
        or reserved1
        or reserved2
        or colors
        or header not in (40, 108, 124)
        or not 1 <= width <= MAX_DIMENSION
        or not 1 <= abs(height) <= MAX_DIMENSION
        or width * abs(height) > MAX_PIXELS
        or planes != 1
        or depth not in (24, 32)
        or compression not in (0, 3)
    ):
        raise ClipboardError(_BITMAP_ERROR)
    header_end = _BMP_FILE.size + header
    if compression == 3:
        if (
            depth != 32
            or len(data) < info_end + _BMP_MASKS.size
            or _BMP_MASKS.unpack_from(data, info_end) != (0xFF0000, 0xFF00, 0xFF)
        ):
            raise ClipboardError(_BITMAP_ERROR)
        if header == _BMP_INFO.size:
            header_end += _BMP_MASKS.size
    pixel_bytes = depth // 8
    stride = (width * pixel_bytes + 3) & ~3
    rows = abs(height)
    pixels_length = stride * rows
    if (
        offset != header_end
        or offset + pixels_length != len(data)
        or image_size not in (0, pixels_length)
    ):
        raise ClipboardError(_BITMAP_ERROR)

    # Positive BMP heights store rows bottom up. The fourth sample, when
    # present, is not reliable alpha in a Windows clipboard DIB.
    order = range(rows - 1, -1, -1) if height > 0 else range(rows)
    compressor = zlib.compressobj(level=1)
    compressed = bytearray()
    scanline = bytearray(1 + width * 3)
    for row in order:
        start = offset + stride * row
        bgr = data[start : start + width * pixel_bytes]
        scanline[1::3] = bgr[2::pixel_bytes]
        scanline[2::3] = bgr[1::pixel_bytes]
        scanline[3::3] = bgr[::pixel_bytes]
        compressed.extend(compressor.compress(scanline))
    compressed.extend(compressor.flush())
    ihdr = struct.pack(">IIBBBBB", width, rows, 8, 2, 0, 0, 0)
    png = (
        _PNG_SIGNATURE
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", compressed)
        + _chunk(b"IEND", b"")
    )
    if len(png) > MAX_BYTES:
        raise ClipboardError(_BITMAP_ERROR)
    return png


class Reader:
    """A discovered command and sanitized environment, not a clipboard cache."""

    __slots__ = ("command", "env", "helper", "allow_bitmap", "cleanup_verified")

    def __init__(self, command, environment, *, helper, allow_bitmap=False):
        if helper not in ("wl-paste", "xclip"):
            raise ClipboardError("Host clipboard helper is unsupported.")
        self.command = tuple(command)
        self.env = dict(environment)
        self.helper = helper
        self.allow_bitmap = allow_bitmap
        self.cleanup_verified = True

    def _command(self, mime=None):
        if self.helper == "wl-paste":
            arguments = (
                ("--list-types",)
                if mime is None
                else (
                    "--no-newline",
                    "--type",
                    mime,
                )
            )
        else:
            arguments = (
                "-selection",
                "clipboard",
                "-target",
                mime or "TARGETS",
                "-out",
            )
        return (self.command[0], *arguments)

    def read_selection(self):
        """One bounded type negotiation and selected payload read; no retries."""
        deadline = time.monotonic() + READ_TIMEOUT
        offered = self._read(self._command(), MAX_METADATA_BYTES, deadline)
        try:
            targets = offered.decode("ascii").split()
        except UnicodeError:
            raise ClipboardError(
                "Host clipboard offered invalid content types."
            ) from None
        if len(targets) > MAX_TARGETS:
            raise ClipboardError("Host clipboard offered too many content types.")
        # Explicit copied files win over an application's optional PNG thumbnail.
        candidates = (*FILE_TYPES, "image/png")
        if self.allow_bitmap:
            candidates += ("image/bmp",)
        mime = next((kind for kind in candidates if kind in targets), None)
        if mime is None:
            raise ClipboardError(
                "Host clipboard contains no supported image or copied files."
            )
        limit = MAX_METADATA_BYTES if mime in FILE_TYPES else MAX_BYTES
        data = self._read(self._command(mime), limit, deadline)
        if mime == "image/bmp":
            return "image/png", _bitmap_to_png(data)
        if mime == "image/png" and not data.startswith(_PNG_SIGNATURE):
            raise ClipboardError("Host clipboard does not contain a PNG image.")
        return mime, data

    def read_png(self) -> bytes:
        """Explicit PNG-only read, retained for the bounded image reader."""
        data = self._read(self.command, MAX_BYTES, time.monotonic() + READ_TIMEOUT)
        if not data.startswith(_PNG_SIGNATURE):
            raise ClipboardError("Host clipboard does not contain a PNG image.")
        return data

    def _read(self, command, limit, deadline):
        process = None
        try:
            if not self.cleanup_verified:
                raise ClipboardError("Host clipboard helper cleanup is unverified.")
            if time.monotonic() >= deadline:
                raise ClipboardError("Host clipboard read timed out.")
            self.cleanup_verified = False
            process = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=self.env,
                shell=False,
                close_fds=True,
                bufsize=0,
            )
            descriptor = process.stdout.fileno()
            os.set_blocking(descriptor, False)
            output = bytearray()
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ClipboardError("Host clipboard read timed out.")
                try:
                    ready, _, _ = select.select([descriptor], [], [], remaining)
                    if not ready:
                        raise ClipboardError("Host clipboard read timed out.")
                    chunk = os.read(descriptor, min(65536, limit + 1 - len(output)))
                except (BlockingIOError, InterruptedError):
                    continue
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > limit:
                    raise ClipboardError("Host clipboard data exceeds its size limit.")
            if process.wait(timeout=max(0, deadline - time.monotonic())) != 0:
                raise ClipboardError("Host clipboard read failed.")
        except ClipboardError:
            raise
        except subprocess.TimeoutExpired:
            raise ClipboardError("Host clipboard read timed out.") from None
        except (OSError, ValueError, subprocess.SubprocessError):
            raise ClipboardError("Host clipboard read failed.") from None
        finally:
            if process is not None:
                self.cleanup_verified = _reap(process)
        if not self.cleanup_verified:
            raise ClipboardError("Host clipboard helper cleanup is unverified.")
        return bytes(output)

"""Embedded display for the existing native persistent-session terminal client.

``LocalPTY`` is stdlib-only. ``NativeTerminal`` additionally requires Textual
8.2.x and pyte 0.8.x. No client starts on mount, focus, or tab selection: the
owner must explicitly call ``connect(command, env, on_close=lease.release)``
with a validated native-client command and a sanitized, complete environment.
That action may create/take control of a native terminal; browsing must not.

The local PTY is only the native client's stdio transport, never a replacement
workspace shell. Disconnect terminates/reaps that client, not the native shell.
If the command enters a container, it must preserve terminal stdio there (for
example, ``podman exec -it``); an exec command using only pipes cannot propagate
pane dimensions to the existing native helper. The widget never rewrites it.
No output is logged, interpreted as Rich markup, or forwarded to the host
terminal. All OSC/DCS/APC/PM/SOS strings (including clipboard and links) are
discarded before emulation. This is a bounded VT-style emulator, not a complete
xterm implementation; mouse, images, hyperlinks, complex grapheme clusters and
extended keyboard protocols are unsupported. Host acceptance remains separate.
"""

import asyncio
import codecs
import errno
import fcntl
from functools import lru_cache
import os
import re
import signal
import struct
import subprocess
import termios
import tty
import unicodedata
from collections.abc import Mapping, Sequence


MAX_READ = 64 * 1024
MAX_INPUT = 64 * 1024
MAX_COLUMNS = 400
MAX_ROWS = 160
SCROLLBACK = 1000
MAX_CELL_CODEPOINTS = 16


class TerminalError(RuntimeError):
    """Fixed, non-private diagnostic suitable for a dashboard status label."""


def _size(columns, rows):
    return max(1, min(MAX_COLUMNS, int(columns))), max(1, min(MAX_ROWS, int(rows)))


class LocalPTY:
    """Nonblocking, bounded stdio for one explicitly supplied native client.

    Poll ``read()`` on the UI timer and pass returned bytes only to an emulator.
    Slow readers apply kernel backpressure rather than accumulate/drop output.
    ``send`` returns False if its bounded input queue is full; callers must not
    split a rejected paste. The lease callback runs once on exit, startup failure
    or disconnect; callback errors are reduced to a fixed failure reason.
    """

    def __init__(self):
        self.state = "disconnected"
        self.reason = ""
        self.returncode = None
        self.process = None
        self.fd = None
        self._pending = bytearray()
        self._on_close = None
        self._before_close_fd = None

    def connect(
        self, command, env, on_close=None, *, columns=80, rows=24, _pass_fds=()
    ):
        if self.fd is not None or self.process is not None:
            raise TerminalError("Disconnect the current terminal client first.")
        self._on_close = on_close
        self.returncode = None
        self.reason = ""
        master = slave = None
        try:
            if (
                isinstance(command, (str, bytes))
                or not isinstance(command, Sequence)
                or not command
                or not all(isinstance(part, str) and part for part in command)
                or not isinstance(env, Mapping)
                or type(_pass_fds) is not tuple
                or len(_pass_fds) > 2
                or any(
                    type(fd) is not int or fd < 3 or os.get_inheritable(fd)
                    for fd in _pass_fds
                )
                or len(set(_pass_fds)) != len(_pass_fds)
            ):
                raise ValueError("Invalid client specification")
            child_env = dict(env)  # Never inherit ambient provider/vault values.
            child_env.setdefault("TERM", "xterm-256color")
            master, slave = os.openpty()
            tty.setraw(slave)
            columns, rows = _size(columns, rows)
            fcntl.ioctl(
                slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0)
            )
            self.process = subprocess.Popen(
                list(command),
                stdin=slave,
                stdout=slave,
                stderr=subprocess.DEVNULL,
                env=child_env,
                close_fds=True,
                pass_fds=_pass_fds,
                start_new_session=True,
            )
            os.set_blocking(master, False)
            self.fd, master = master, None
            self.state = "connected"
        except (OSError, ValueError, TypeError):
            self.disconnect()
            self.state, self.reason = (
                "failed",
                "Native terminal client could not start.",
            )
            raise TerminalError(self.reason) from None
        finally:
            for fd in (master, slave):
                if fd is not None:
                    os.close(fd)

    def resize(self, columns, rows):
        if self.fd is None:
            return
        columns, rows = _size(columns, rows)
        try:
            fcntl.ioctl(
                self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0)
            )
            # start_new_session gives the native client its own process group.
            # An explicit signal also works without a controlling local tty.
            if self.process is not None:
                os.killpg(self.process.pid, signal.SIGWINCH)
        except ProcessLookupError:
            pass
        except OSError:
            self._fail("Native terminal resize failed.")

    def _flush(self):
        while self.fd is not None and self._pending:
            try:
                written = os.write(self.fd, self._pending)
                if not written:
                    break
                del self._pending[:written]
            except BlockingIOError:
                break
            except OSError:
                self._fail("Native terminal input closed.")
                break

    def send(self, content):
        if self.fd is None or not isinstance(content, bytes):
            return False
        if len(content) + len(self._pending) > MAX_INPUT:
            return False
        self._pending.extend(content)
        self._flush()
        return self.state == "connected"

    def read(self, limit=MAX_READ):
        """Return at most MAX_READ bytes; no blocking reads or signal handlers."""
        self._flush()
        if self.fd is None:
            return b""
        result = bytearray()
        limit = max(1, min(MAX_READ, int(limit)))
        try:
            while len(result) < limit:
                try:
                    chunk = os.read(self.fd, min(8192, limit - len(result)))
                except BlockingIOError:
                    break
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    chunk = b""  # Linux PTY EOF after the slave closes.
                if not chunk:
                    self.disconnect(_state="exited")
                    break
                result.extend(chunk)
        except OSError:
            self._fail("Native terminal output closed.")
        # A dead client can leave an inherited slave open in a descendant.
        if self.process is not None and self.process.poll() is not None and not result:
            self.disconnect(_state="exited")
        return bytes(result)

    def _fail(self, reason):
        self.disconnect(_state="failed")
        self.reason = reason

    def disconnect(self, *, _state="disconnected"):
        """Release local resources only; never send ``exit`` or remove a shell."""
        process, self.process = self.process, None
        if process is not None:
            if _state == "exited":
                try:
                    process.wait(timeout=0.05)
                except subprocess.TimeoutExpired:
                    pass
            # Kill this client's group even if its leader already exited.
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=0.2)
            except subprocess.TimeoutExpired:
                pass
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
            self.returncode = process.returncode
        if self.fd is not None:
            fd, self.fd = self.fd, None
            before_close = self._before_close_fd
            if before_close is not None:
                try:
                    before_close(fd)
                except Exception:
                    pass
            os.close(fd)
        self._pending.clear()
        self.state = _state
        self.reason = ""
        if _state == "exited" and self.returncode not in (None, 0):
            self.state, self.reason = (
                "failed",
                "Native terminal client exited unsuccessfully.",
            )
        callback, self._on_close = self._on_close, None
        if callback is not None:
            try:
                callback()
            except Exception:
                self.state, self.reason = "failed", "Terminal lease release failed."


_SAFE_TEXT_RE = re.compile(r"[\x08-\x0d\x20-\x7e\xa0-\U0010ffff]+")
_STRING_BODY_RE = re.compile(r"[^\x07\x1b\x9c]+")
_DISCARD_CSI_RE = re.compile(r"[ -?]+")


class ControlFilter:
    """Incremental UTF-8/control filter with constant-sized escape storage."""

    def __init__(self):
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self.state = "text"
        self.escape = ""

    def feed(self, content):
        decoded = self.decoder.decode(content)
        if not decoded:
            return ""
        output = []
        pos = 0
        length = len(decoded)
        while pos < length:
            state = self.state
            if state == "text":
                match = _SAFE_TEXT_RE.match(decoded, pos)
                if match is not None:
                    output.append(match.group(0))
                    pos = match.end()
                    if pos >= length:
                        break
            elif state == "string":
                match = _STRING_BODY_RE.match(decoded, pos)
                if match is not None:
                    pos = match.end()
                    if pos >= length:
                        break
            elif state == "discard_csi":
                match = _DISCARD_CSI_RE.match(decoded, pos)
                if match is not None:
                    pos = match.end()
                    if pos >= length:
                        break

            char = decoded[pos]
            pos += 1
            if state in ("string", "string_escape"):
                if char in ("\a", "\x9c") or (
                    state == "string_escape" and char == "\\"
                ):
                    self.state = "text"
                else:
                    self.state = "string_escape" if char == "\x1b" else "string"
                continue
            if char == "\x1b":
                self.state, self.escape = "escape", char
                continue
            if char in ("\x90", "\x98", "\x9d", "\x9e", "\x9f"):
                self.state, self.escape = "string", ""
                continue
            if char == "\x9b":
                self.state, self.escape = "csi", "\x1b["
                continue
            if state == "escape":
                if char in "]P_X^":
                    self.state, self.escape = "string", ""
                elif char == "[":
                    self.state, self.escape = "csi", "\x1b["
                elif char in "()%#":
                    self.state, self.escape = "charset", self.escape + char
                else:
                    if "0" <= char <= "~":
                        output.append(self.escape + char)
                    self.state, self.escape = "text", ""
                continue
            if state == "charset":
                if "0" <= char <= "~":
                    output.append(self.escape + char)
                self.state, self.escape = "text", ""
                continue
            if state in ("csi", "discard_csi"):
                if "@" <= char <= "~":
                    if state == "csi":
                        output.append(self.escape + char)
                    self.state, self.escape = "text", ""
                elif " " <= char <= "?":
                    if state == "csi":
                        self.escape += char
                        if len(self.escape) > 128:
                            self.state, self.escape = "discard_csi", ""
                else:
                    self.state, self.escape = "text", ""
                continue
            if char in "\b\t\n\v\f\r" or (char >= " " and not "\x7f" <= char <= "\x9f"):
                output.append(char)
        return "".join(output)


try:
    import pyte
except ImportError:
    pyte = None


if pyte is not None:

    class _Bounds:
        def alignment_display(self):
            # ESC # 8 fills every cell. It is a hardware test pattern, and
            # repeating it would hold the terminal's worker for minutes.
            pass

        def draw(self, data):
            if data.isascii():
                super().draw(data)
                return
            # pyte appends combining marks to a cell. Bound that cell too, not
            # just the number of rows: a combining-only stream has no width.
            start = 0
            for index, char in enumerate(data):
                if not unicodedata.combining(char):
                    continue
                if start < index:
                    super().draw(data[start:index])
                cursor = self.cursor
                if cursor.x:
                    previous = self.buffer[cursor.y][cursor.x - 1]
                elif cursor.y:
                    previous = self.buffer[cursor.y - 1][self.columns - 1]
                else:
                    previous = self.default_char
                if len(previous.data) < MAX_CELL_CODEPOINTS:
                    super().draw(char)
                    if not cursor.x and cursor.y:
                        self.dirty.add(cursor.y - 1)
                start = index + 1
            if start < len(data):
                super().draw(data[start:])

        def save_cursor(self):
            # Repeated ESC 7 must not grow pyte's savepoint stack forever.
            if len(self.savepoints) >= 16:
                del self.savepoints[0]
            super().save_cursor()

        def resize(self, lines=None, columns=None):
            lines = lines or self.lines
            columns = columns or self.columns
            if lines == self.lines and columns == self.columns:
                return
            # Snap scrolled-up history back to bottom before mutating geometry.
            history = getattr(self, "history", None)
            while history is not None and self.history.position < self.history.size:
                self.next_page()
            if lines < self.lines:
                # Trim unused rows below the cursor first, matching real
                # terminals instead of discarding top output on shrink.
                drop_top = max(0, self.cursor.y + 1 - lines)
                if drop_top:
                    for y in range(lines):
                        src = y + drop_top
                        if src in self.buffer:
                            self.buffer[y] = self.buffer.pop(src)
                        else:
                            self.buffer.pop(y, None)
                for row in list(self.buffer):
                    if row >= lines:
                        self.buffer.pop(row, None)
                self.cursor.y = max(0, min(lines - 1, self.cursor.y - drop_top))
            if columns < self.columns:
                for line in self.buffer.values():
                    for x in list(line):
                        if x >= columns:
                            line.pop(x, None)
                self.cursor.x = min(self.cursor.x, columns - 1)
            self.lines, self.columns = lines, columns
            self.set_margins()
            self.dirty = set(range(lines))

    class _Screen(_Bounds, pyte.HistoryScreen):
        pass

    class _PlainScreen(_Bounds, pyte.Screen):
        """No scrollback, so none of its hooks on every access, which halve speed.

        It shows no colors, so an erased cell is simply an absent one, and
        reverse video, which rewrites every cell, is ignored.
        """

        def erase_in_line(self, how=0, private=False):
            line = self.buffer.get(self.cursor.y)
            if line:
                first = self.cursor.x if how == 0 else 0
                last = self.cursor.x if how == 1 else self.columns - 1
                for x in [x for x in line if first <= x <= last]:
                    del line[x]
            self.dirty.add(self.cursor.y)

        def erase_in_display(self, how=0, *args, **kwargs):
            if how == 0:
                rows = range(self.cursor.y + 1, self.lines)
            elif how == 1:
                rows = range(self.cursor.y)
            else:
                rows = range(self.lines)
            for y in [y for y in self.buffer if y in rows]:
                del self.buffer[y]
            self.dirty.update(rows)
            if how in (0, 1):
                self.erase_in_line(how)

        def set_mode(self, *modes, **kwargs):
            modes = [m for m in modes if not (kwargs.get("private") and m == 5)]
            if modes:
                super().set_mode(*modes, **kwargs)

        def reset_mode(self, *modes, **kwargs):
            modes = [m for m in modes if not (kwargs.get("private") and m == 5)]
            if modes:
                super().reset_mode(*modes, **kwargs)

    class TerminalEmulator:
        """Bounded screen model with a separate DEC alternate-screen buffer."""

        def __init__(self, columns=80, rows=24, *, history=SCROLLBACK, send=None):
            columns, rows = _size(columns, rows)
            history = max(0, min(SCROLLBACK, history))
            if history:
                self.main = _Screen(columns, rows, history=history)
                self.alternate = _Screen(columns, rows, history=0)
            else:
                self.main = _PlainScreen(columns, rows)
                self.alternate = _PlainScreen(columns, rows)
            self.screen = self.main
            self.application_cursor = False
            self.bracketed_paste = False
            self.send = send
            self.filter = ControlFilter()
            self.stream = pyte.Stream(self)

        def __getattr__(self, name):
            if name not in pyte.Stream.events:
                raise AttributeError(name)
            # pyte caches dispatch functions, so resolve the active buffer when
            # called, not when Stream attaches its listener.
            return lambda *args, **kwargs: getattr(self.screen, name)(*args, **kwargs)

        def set_mode(self, *modes, **kwargs):
            self._mode(True, modes, kwargs.get("private", False))

        def reset_mode(self, *modes, **kwargs):
            self._mode(False, modes, kwargs.get("private", False))

        def _mode(self, enabled, modes, private):
            for mode in modes:
                if private and mode in (47, 1047, 1049):
                    if enabled and self.screen is self.main:
                        if mode != 47:
                            self.alternate.reset()
                        self.screen = self.alternate
                    elif not enabled:
                        self.screen = self.main
                elif private and mode == 1:
                    self.application_cursor = enabled
                elif private and mode == 2004:
                    self.bracketed_paste = enabled
                elif mode in ((5, 6, 7, 25) if private else (4, 20)):
                    method = self.screen.set_mode if enabled else self.screen.reset_mode
                    method(mode, private=private)

        def reset(self):
            self.main.reset()
            self.main.savepoints.clear()
            self.alternate.reset()
            self.alternate.savepoints.clear()
            self.screen = self.main
            self.filter = ControlFilter()
            self.stream = pyte.Stream(self)
            self.application_cursor = self.bracketed_paste = False

        def report_device_status(self, mode, **kwargs):
            # Replies go to the local client, never to the host terminal.
            if self.send is not None:
                if mode == 5:
                    self.send(b"\x1b[0n")
                elif mode == 6:
                    private = "?" if kwargs.get("private") else ""
                    self.send(
                        f"\x1b[{private}{self.screen.cursor.y + 1};{self.screen.cursor.x + 1}R".encode()
                    )

        def report_device_attributes(self, *args, **kwargs):
            if self.send is not None:
                self.send(b"\x1b[?6c")

        def feed(self, content):
            try:
                self.stream.feed(self.filter.feed(content))
            except (TypeError, ValueError, IndexError, KeyError, AssertionError):
                # Unsupported/malformed terminal commands must not produce a
                # Textual error report containing private emulator locals.
                raise TerminalError("Native terminal output is unsupported.") from None

        def resize(self, columns, rows):
            columns, rows = _size(columns, rows)
            for screen in (self.main, self.alternate):
                screen.resize(lines=rows, columns=columns)

        def key(self, key, character=None):
            return key_bytes(key, character, application_cursor=self.application_cursor)

        def paste(self, text):
            # Reserve Ctrl-] for detach even in paste and disallow pasted ESC
            # from terminating the bracketed-paste wrapper early.
            content = text.replace("\x1b", "").replace("\x1d", "").replace("\r\n", "\n")
            content = content.replace("\n", "\r").encode("utf-8", "replace")
            return (
                b"\x1b[200~" + content + b"\x1b[201~"
                if self.bracketed_paste
                else content
            )

else:
    TerminalEmulator = None


_SPECIAL_KEYS = {
    "enter": b"\r",
    "tab": b"\t",
    "backspace": b"\x7f",
    "escape": b"\x1b",
    "shift+tab": b"\x1b[Z",
    "insert": b"\x1b[2~",
    "delete": b"\x1b[3~",
    "pageup": b"\x1b[5~",
    "pagedown": b"\x1b[6~",
    "f1": b"\x1bOP",
    "f2": b"\x1bOQ",
    "f3": b"\x1bOR",
    "f4": b"\x1bOS",
    "f5": b"\x1b[15~",
    "f6": b"\x1b[17~",
    "f7": b"\x1b[18~",
    "f8": b"\x1b[19~",
    "f9": b"\x1b[20~",
    "f10": b"\x1b[21~",
    "f11": b"\x1b[23~",
    "f12": b"\x1b[24~",
    "ctrl+space": b"\x00",
    "ctrl+at": b"\x00",
    "ctrl+left_square_bracket": b"\x1b",
    "ctrl+backslash": b"\x1c",
    "ctrl+circumflex_accent": b"\x1e",
    "ctrl+underscore": b"\x1f",
}
_ARROW_KEYS = {
    "up": "A",
    "down": "B",
    "right": "C",
    "left": "D",
    "home": "H",
    "end": "F",
}
_COLORS = {
    "black": "black",
    "red": "red",
    "green": "green",
    "yellow": "yellow",
    "blue": "blue",
    "magenta": "magenta",
    "cyan": "cyan",
    "white": "white",
    "brown": "yellow",
    "brightblack": "bright_black",
    "brightred": "bright_red",
    "brightgreen": "bright_green",
    "brightbrown": "bright_yellow",
    "brightblue": "bright_blue",
    "brightmagenta": "bright_magenta",
    "brightcyan": "bright_cyan",
    "brightwhite": "bright_white",
}
_HEX_COLOR_RE = re.compile(r"[0-9a-fA-F]{6}")


def _resolve_color(value):
    if not isinstance(value, str) or value == "default":
        return None
    if len(value) == 6 and _HEX_COLOR_RE.fullmatch(value):
        return "#" + value
    return _COLORS.get(value)


def key_bytes(key, character=None, *, application_cursor=False):
    """Translate Textual key names, without consuming dashboard keys globally."""
    if key in ("ctrl+]", "ctrl+right_square_bracket"):
        return None  # Local detach, never sent to the native shell.
    mapped = _SPECIAL_KEYS.get(key)
    if mapped is not None:
        return mapped
    parts = key.split("+")
    base = parts[-1]
    if base in _ARROW_KEYS:
        modifiers = set(parts[:-1])
        if modifiers:
            number = (
                1
                + (1 if "shift" in modifiers else 0)
                + (2 if "alt" in modifiers else 0)
                + (4 if "ctrl" in modifiers else 0)
            )
            return f"\x1b[1;{number}{_ARROW_KEYS[base]}".encode()
        return ("\x1bO" if application_cursor else "\x1b[").encode() + _ARROW_KEYS[
            base
        ].encode()
    if key.startswith("ctrl+") and len(base) == 1 and "a" <= base.lower() <= "z":
        return bytes([ord(base.lower()) - 96])
    if key.startswith("alt+") and len(base) == 1:
        return b"\x1b" + base.encode("utf-8")
    if character is not None and len(character) == 1:
        return character.encode("utf-8", "replace")
    return None


try:
    from rich.segment import Segment
    from rich.style import Style
    from textual import events
    from textual.geometry import Region
    from textual.message import Message
    from textual.strip import Strip
    from textual.widget import Widget

    if __package__:
        from .tui_clipboard import SelectableViewport
    else:
        from tui_clipboard import SelectableViewport
except ImportError:
    Widget = None


if Widget is not None and pyte is not None:

    @lru_cache(maxsize=1024)
    def _cell_style(fg, bg, bold, italic, underline, strike, reverse):
        return Style(
            color=_resolve_color(fg),
            bgcolor=_resolve_color(bg),
            bold=bold,
            italic=italic,
            underline=underline,
            strike=strike,
            reverse=reverse,
        )

    class NativeTerminal(SelectableViewport, Widget, can_focus=True):
        """Explicit-connect embedded terminal; Textual alone owns UI signals.

        ``state`` / ``reason`` are fixed transport status, not proof of native
        protocol readiness. Listen for ``StateChanged`` and ``Detached``. Mount
        starts no client; connected PTY I/O uses event-driven nonblocking reads
        with a paused-when-idle liveness fallback timer. Ctrl-] disconnects and blurs;
        the dashboard should restore focus on ``Detached``. Dashboard priority
        shortcuts must be disabled while this widget has focus, since priority
        app bindings run before widget input handlers.
        """

        DEFAULT_CSS = (
            "NativeTerminal { width: 1fr; height: 1fr; overflow: hidden hidden; }"
        )
        _accepts_clipboard_paste = True

        class StateChanged(Message):
            def __init__(self, terminal):
                self.terminal = terminal
                self.state, self.reason = terminal.state, terminal.reason
                super().__init__()

        class Detached(Message):
            pass

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.transport = LocalPTY()
            self.transport._before_close_fd = self._detach_io
            self.emulator = TerminalEmulator(send=self._send_input)
            self._last_status = (self.state, self.reason)
            self._row_cache = {}
            self._cache_meta = None
            self._last_cursor = None
            self._io_loop = None
            self._watched_read_fd = None
            self._watched_write_fd = None
            self._poll_timer = None
            self._poll_timer_fallback = False

        @property
        def state(self):
            return self.transport.state

        @property
        def reason(self):
            return self.transport.reason

        def on_mount(self):
            self._poll_timer = self.set_interval(0.25, self._poll, pause=True)
            if self.transport.fd is not None:
                self._attach_io()

        def _attach_io(self):
            fd = self.transport.fd
            if fd is None:
                return
            if self._watched_read_fd is not None and self._watched_read_fd != fd:
                self._detach_io()
            attached = self._watched_read_fd == fd
            if not attached:
                try:
                    loop = asyncio.get_running_loop()
                    loop.add_reader(fd, self._on_pty_readable)
                except (RuntimeError, NotImplementedError, OSError, ValueError):
                    pass
                else:
                    self._io_loop = loop
                    self._watched_read_fd = fd
                    attached = True
            if attached and self.transport._pending:
                self._watch_writable()
            if self._poll_timer is not None:
                if attached:
                    if self._poll_timer_fallback:
                        self._poll_timer.stop()
                        self._poll_timer = self.set_interval(0.25, self._poll)
                        self._poll_timer_fallback = False
                    else:
                        self._poll_timer.resume()
                else:
                    if not self._poll_timer_fallback:
                        self._poll_timer.stop()
                        self._poll_timer = self.set_interval(1 / 60, self._poll)
                        self._poll_timer_fallback = True
                    else:
                        self._poll_timer.resume()

        def _watch_writable(self):
            fd = self.transport.fd
            if (
                fd is None
                or not self.transport._pending
                or self._io_loop is None
                or self._watched_write_fd == fd
            ):
                return
            try:
                self._io_loop.add_writer(fd, self._on_pty_writable)
            except (RuntimeError, NotImplementedError, OSError, ValueError):
                return
            self._watched_write_fd = fd

        def _unwatch_writable(self, fd=None):
            target = self._watched_write_fd if fd is None else fd
            if target is None or self._watched_write_fd != target:
                return
            self._watched_write_fd = None
            if self._io_loop is not None:
                try:
                    self._io_loop.remove_writer(target)
                except (RuntimeError, ValueError, OSError):
                    pass

        def _detach_io(self, fd=None):
            loop = self._io_loop
            read_fd = self._watched_read_fd
            write_fd = self._watched_write_fd
            if fd is None or read_fd == fd:
                self._watched_read_fd = None
                if loop is not None and read_fd is not None:
                    try:
                        loop.remove_reader(read_fd)
                    except (RuntimeError, ValueError, OSError):
                        pass
            if fd is None or write_fd == fd:
                self._watched_write_fd = None
                if loop is not None and write_fd is not None:
                    try:
                        loop.remove_writer(write_fd)
                    except (RuntimeError, ValueError, OSError):
                        pass
            if self._watched_read_fd is None and self._watched_write_fd is None:
                self._io_loop = None
            if self._poll_timer is not None and self.transport.fd is None:
                self._poll_timer.pause()

        def _send_input(self, content):
            ok = self.transport.send(content)
            if self.transport.fd is not None and self.transport._pending:
                self._watch_writable()
            else:
                self._unwatch_writable()
            self._notify_state()
            return ok

        def _on_pty_readable(self):
            if self.transport.fd is None:
                self._detach_io()
                return
            self._poll()
            if self.transport.fd is not None and self.transport._pending:
                self._watch_writable()
            else:
                self._unwatch_writable()

        def _on_pty_writable(self):
            if self.transport.fd is None:
                self._detach_io()
                return
            self.transport._flush()
            if self.transport.fd is None or not self.transport._pending:
                self._unwatch_writable()
            self._notify_state()

        def connect(self, command, env, on_close=None):
            columns, rows = _size(
                self.content_size.width or 80, self.content_size.height or 24
            )
            if self.transport.fd is not None:
                raise TerminalError("Disconnect the current terminal client first.")
            self.emulator = TerminalEmulator(columns, rows, send=self._send_input)
            self._invalidate_cache()
            try:
                self.transport.connect(
                    command, env, on_close, columns=columns, rows=rows
                )
                self.display = True
                self._attach_io()
            finally:
                self._notify_state()
                self.refresh()

        def disconnect(self):
            self._detach_io()
            self.transport.disconnect()
            if self._poll_timer is not None:
                self._poll_timer.pause()
            self.emulator.reset()
            self._invalidate_cache()
            if self.is_attached and self in self.screen.selections:
                self.screen.clear_selection()
            self._notify_state()
            self.refresh()

        def on_unmount(self):
            self.disconnect()

        def _notify_state(self):
            status = (self.state, self.reason)
            if status != self._last_status:
                self._last_status = status
                self.post_message(self.StateChanged(self))

        def _invalidate_cache(self):
            self._row_cache.clear()
            self._cache_meta = None
            self._last_cursor = None

        def _cursor_cell(self, screen):
            if self.has_focus and not screen.cursor.hidden and screen.columns > 0:
                return (min(screen.cursor.x, screen.columns - 1), screen.cursor.y)
            return None

        def _sync_dirty_rows(self, width):
            """Invalidate cached Strips for modified or cursor-affected rows.

            Returns ``None`` for a full repaint or a set of changed row indexes.
            """
            screen = self.emulator.screen
            meta = (
                id(screen),
                width,
                screen.columns,
                screen.lines,
                screen.history.position,
            )
            cursor = self._cursor_cell(screen)
            if meta != self._cache_meta:
                self._cache_meta = meta
                self._row_cache.clear()
                self._last_cursor = cursor
                screen.dirty.clear()
                return None
            changed = set()
            if screen.dirty:
                changed.update(screen.dirty)
                screen.dirty.clear()
            if cursor != self._last_cursor:
                if self._last_cursor is not None:
                    changed.add(self._last_cursor[1])
                if cursor is not None:
                    changed.add(cursor[1])
                self._last_cursor = cursor
            for row in changed:
                self._row_cache.pop(row, None)
            return changed

        def _refresh_dirty(self):
            width, height = self.content_size.width, self.content_size.height
            if width <= 0 or height <= 0:
                self._invalidate_cache()
                self.refresh()
                return
            changed = self._sync_dirty_rows(width)
            if changed is None or len(changed) >= max(1, height // 2):
                self.refresh()
                return
            regions = [Region(0, y, width, 1) for y in changed if 0 <= y < height]
            if regions:
                self.refresh(*regions)

        def _poll(self):
            content = self.transport.read()
            if content:
                try:
                    self.emulator.feed(content)
                except TerminalError:
                    self.transport._fail("Native terminal output is unsupported.")
                    self._invalidate_cache()
                    self.refresh()
                else:
                    self._refresh_dirty()
            self._notify_state()

        def on_resize(self, event):
            if self.content_size.width <= 0 or self.content_size.height <= 0:
                return
            columns, rows = _size(self.content_size.width, self.content_size.height)
            self.emulator.resize(columns, rows)
            self.transport.resize(columns, rows)
            self._invalidate_cache()
            self._notify_state()
            self.refresh()

        def on_focus(self):
            self._invalidate_cache()
            self.refresh()

        def on_blur(self):
            self._invalidate_cache()
            self.refresh()

        def on_key(self, event: events.Key):
            if not self.has_focus or self.state != "connected":
                return
            # Focused terminal owns input, including Ctrl-C and Tab. None of
            # these bindings are installed globally or on the dashboard.
            event.stop()
            event.prevent_default()
            if self.screen.selections:
                self.screen.clear_selection()
            if event.key in ("ctrl+]", "ctrl+right_square_bracket"):
                self.disconnect()
                self.blur()
                self.post_message(self.Detached())
            elif event.key in ("shift+pageup", "shift+pagedown"):
                method = (
                    self.emulator.screen.prev_page
                    if event.key == "shift+pageup"
                    else self.emulator.screen.next_page
                )
                method()
                self._invalidate_cache()
                self.refresh()
            else:
                content = self.emulator.key(event.key, event.character)
                if content is not None:
                    self._send_input(content)

        def on_paste(self, event: events.Paste):
            if self.has_focus and self.state == "connected":
                event.stop()
                event.prevent_default()
                # Bound before encoding/copying a large clipboard payload.
                if len(event.text) > MAX_INPUT:
                    self.notify(
                        "Paste exceeds the terminal's 64 KiB input limit.",
                        severity="warning",
                    )
                    return
                content = self.emulator.paste(event.text)
                if len(content) > MAX_INPUT:
                    self.notify(
                        "Paste exceeds the terminal's 64 KiB input limit.",
                        severity="warning",
                    )
                    return
                if not self._send_input(content):
                    self.notify(
                        (
                            "Terminal input is busy; the paste was not queued."
                            if self.state == "connected"
                            else "Terminal input failed; paste may have been partly sent. Inspect the shell before retrying."
                        ),
                        severity="warning",
                    )
                elif self.screen.selections:
                    self.screen.clear_selection()

        _color = staticmethod(_resolve_color)

        def _selection_line(self, y):
            width = self.content_size.width
            screen = self.emulator.screen
            if y >= screen.lines:
                return Strip.blank(width)
            self._sync_dirty_rows(width)
            cached = self._row_cache.get(y)
            if cached is not None:
                return cached
            line = screen.buffer[y]
            columns = min(width, screen.columns)
            cursor = self._last_cursor
            cursor_x = cursor[0] if (cursor is not None and cursor[1] == y) else -1
            segments = []
            run_key = None
            run_chars = []
            for x in range(columns):
                cell = line[x]
                data = cell.data
                if not data:  # The trailing cell of a wide code point.
                    continue
                reverse = (not cell.reverse) if x == cursor_x else cell.reverse
                key = (
                    cell.fg,
                    cell.bg,
                    cell.bold,
                    cell.italics,
                    cell.underscore,
                    cell.strikethrough,
                    reverse,
                )
                if key == run_key:
                    run_chars.append(data)
                else:
                    if run_chars:
                        segments.append(
                            Segment("".join(run_chars), _cell_style(*run_key))
                        )
                    run_key = key
                    run_chars = [data]
            if run_chars:
                # Segment text is literal; no markup, OSC links, or raw ANSI.
                segments.append(Segment("".join(run_chars), _cell_style(*run_key)))
            strip = Strip(segments).adjust_cell_length(width)
            self._row_cache[y] = strip
            return strip

else:

    class NativeTerminal:
        def __init__(self, *args, **kwargs):
            raise TerminalError(
                "Embedded terminal requires textual>=8.2.8,<9 and pyte>=0.8.2,<0.9."
            )

"""Relay the normal TUI through a PTY, showing progress until it renders text."""

import codecs
import errno
from concurrent.futures import ThreadPoolExecutor
import fcntl
import os
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import threading
import time
import tty
import unicodedata

if __package__:
    from . import host_drop_input, startup_output
else:
    import host_drop_input
    import startup_output


class VisibleOutput:
    """Ignore terminal setup, queries, titles, blank frames and control strings."""

    def __init__(self):
        self.state = "text"
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")

    def feed(self, output):
        visible = False
        for char in self.decoder.decode(output):
            if self.state == "text":
                if char == "\x1b":
                    self.state = "escape"
                elif char.isprintable() and not char.isspace():
                    visible = True
            elif self.state == "escape":
                if char == "[":
                    self.state = "csi"
                elif char in "]P_^X":
                    self.state = "string"
                elif " " <= char <= "/":
                    self.state = "esc_intermediate"
                else:
                    self.state = "text"
            elif self.state == "esc_intermediate":
                # ISO-2022 ESC sequences can contain multiple intermediates.
                # A designation's final byte is not rendered UI text.
                if char == "\x1b":
                    self.state = "escape"
                elif char in "\x18\x1a" or "0" <= char <= "~":
                    self.state = "text"
            elif self.state == "csi":
                if "@" <= char <= "~":
                    self.state = "text"
            elif self.state == "string":
                if char == "\x07":
                    self.state = "text"
                elif char == "\x1b":
                    self.state = "string_escape"
            elif self.state == "string_escape":
                self.state = "text" if char == "\\" else "string"
        return visible

    def safe_to_draw(self):
        return self.state == "text" and not self.decoder.getstate()[0]


_FACTORY_PREFIX = b"\x1b]778;oc-box-factory:v1:open:"
# A session, and the run of the Factory screens the menu was asked from.
_FACTORY_ID = re.compile(rb"ses[A-Za-z0-9_-]{1,125}(?::F-[0-9a-f]{16})?")
_FACTORY_OWNED_ID = re.compile(rb"ses_[0-9a-f]{32}")
_FACTORY_FRAME_SECONDS = 1.0
# A menu closes after this long without input; its own redraws are not input.
_FACTORY_IDLE_SECONDS = 600.0
# A menu that ended by itself goes on an Enter on an empty line after this pause,
# so the one ending a line still being typed does not count. A window going away
# is not held for longer than the second figure.
_FACTORY_PAUSE_SECONDS = 1.0
_FACTORY_LEAVING_SECONDS = 15.0
_FACTORY_CLOSED = {
    "idle": "nothing was typed for {minutes} minutes",
    "stopping": "the workspace or OpenCode is stopping",
    "input": "that input could not be read",
    "error": "it did not complete",
}
_FACTORY_OPEN_COOLDOWN = 2.0
# The open signal counts only this soon after a key press or click; a slow
# machine may take seconds to answer one.
_FACTORY_INPUT_SECONDS = 10.0
_FACTORY_SEQUENCE_SECONDS = 1.0
_FACTORY_LINE_LIMIT = 1024
_FACTORY_IO_SLICE = 0.05
_FACTORY_REFRESH_SECONDS = 2.0
# What a paging prompt gets back for PageUp and PageDown. Typed text can never
# hold an escape, so neither can be mistaken for an answer.
FACTORY_PAGE_UP = b"\x1b[5~\n"
FACTORY_PAGE_DOWN = b"\x1b[6~\n"
# Cursor and editing keys, plain or with modifiers: the line editor has no
# cursor to move, so they are ignored rather than spoiling the line.
_FACTORY_KEY = re.compile(
    rb"\x1b(?:\[(?:[0-9;]*[ABCDFH]|[1-8](?:;[0-9]+)?~)|O[ABCDFH])"
)
_FACTORY_KEY_START = re.compile(rb"\x1b(?:\[[0-9;]*|O)?")
# The app redraws from its own screen model, so a menu painted over it stays
# until the app sees a size change. Give a proxied resize time to arrive.
_FACTORY_REPAINT_SECONDS = 0.5
# Modes under which the host terminal sends input that the user did not type, or
# sends Enter as something else (9001, win32 input).
_REPORTING_MODES = frozenset(
    (9, 1000, 1001, 1002, 1003, 1004, 1005, 1006, 1015, 1016, 2004, 2031, 2048, 9001)
)
_CSI = re.compile(rb"\x1b\[([<=>?]?)([0-9;:]*)[ -/]*([@-~])")
_CSI_TAIL = re.compile(rb"\x1b(?:\[[<=>?]?[0-9;:]*[ -/]*)?\Z")


class _HostModes:
    """Follow the modes that the native app left on the host terminal."""

    def __init__(self):
        self._tail = b""
        self._reporting = {}
        self._hidden_cursor = self._no_wrap = self._kitty_keys = False
        self._newline = False
        self._modify_keys = b""

    def feed(self, content):
        data = self._tail + content
        end = 0
        for match in _CSI.finditer(data):
            end = match.end()
            self._apply(*match.groups())
        tail = _CSI_TAIL.search(data, end)
        self._tail = tail.group() if tail and len(tail.group()) <= 64 else b""

    def _apply(self, prefix, parameters, final):
        if prefix == b"?" and final in (b"h", b"l"):
            enabled = final == b"h"
            for number in parameters.split(b";"):
                mode = int(number) if number.isdigit() else None
                if mode == 25:
                    self._hidden_cursor = not enabled
                elif mode == 7:
                    self._no_wrap = not enabled
                elif mode in _REPORTING_MODES:
                    # Mouse modes replace each other, so keep the latest last.
                    self._reporting.pop(mode, None)
                    if enabled:
                        self._reporting[mode] = None
        elif not prefix and final in (b"h", b"l") and b"20" in parameters.split(b";"):
            self._newline = final == b"h"
        elif prefix in (b">", b"=") and final == b"u":
            self._kitty_keys = True
        elif prefix == b">" and final == b"m":
            resource, _, value = parameters.partition(b";")
            if resource == b"4":
                self._modify_keys = b"" if value == b"0" else value

    def suspend(self):
        """Return bytes that give a host menu a quiet, empty screen."""
        output = "".join(f"\x1b[?{mode}l" for mode in self._reporting).encode()
        if self._kitty_keys:
            output += b"\x1b[>0u"
        if self._modify_keys:
            output += b"\x1b[>4;0m"
        # End a synchronized update, then reset newline mode (Enter would send two
        # bytes), attributes, left and right margins, origin mode, scroll region,
        # insert mode and character set before clearing: any of them could move
        # or cut what the menu writes.
        return output + (
            b"\x1b[?2026l\x1b[20l\x1b[0m\x1b[?69l\x1b[?6l\x1b[r\x1b[4l\x1b(B\x0f"
            b"\x1b[?7h\x1b[?25h\x1b[2J\x1b[H"
        )

    def resume(self):
        output = b"\x1b[0m\x1b[2J\x1b[H"
        output += "".join(f"\x1b[?{mode}h" for mode in self._reporting).encode()
        if self._kitty_keys:
            output += b"\x1b[<u"
        if self._modify_keys:
            output += b"\x1b[>4;" + self._modify_keys + b"m"
        if self._no_wrap:
            output += b"\x1b[?7l"
        if self._newline:
            output += b"\x1b[20h"
        if self._hidden_cursor:
            output += b"\x1b[?25l"
        return output


class _FactoryFrames:
    """Recognize only fresh, top-level C0/BEL advisory frames.

    Only the exact prefix and a bounded ID can wait for more bytes. Ordinary,
    nested, malformed and stale terminal bytes pass through the existing relay
    filters, including at EOF. Report at most one request per PTY read.
    """

    def __init__(self):
        self._units = host_drop_input._Units()
        self._state = "text"
        self._osc = self._escaped = False
        self._held = bytearray()
        self._expires = 0.0

    def _release(self):
        data = bytes(self._held)
        self._held.clear()
        return data

    def expire(self, now):
        return self._release() if self._held and now >= self._expires else b""

    def finish(self):
        return self._release() + self._units.finish()

    def _track(self, code):
        if self._state == "string":
            if (
                code == 0x9C
                or (self._osc and code == 7)
                or (self._escaped and code == ord("\\"))
            ):
                self._state = "text"
            self._escaped = code == 0x1B
        elif self._state == "escape" and code in tuple(b"]PX^_"):
            self._state = "string"
            self._osc = code == ord("]")
            self._escaped = False
        elif code in (0x90, 0x98, 0x9D, 0x9E, 0x9F):
            self._state = "string"
            self._osc = code == 0x9D
            self._escaped = False
        elif code == 0x9B or (self._state == "escape" and code == ord("[")):
            self._state = "csi"
        elif code == 0x1B:
            # ESC ESC is ambiguous across terminals. Never match at the second
            # ESC, but track a control string if a terminal restarts there.
            self._state = "escape"
        elif code in (0x18, 0x1A):
            self._state = "text"
        elif self._state == "csi":
            if code is not None and 0x40 <= code <= 0x7E:
                self._state = "text"
        elif self._state in ("escape", "intermediate"):
            self._state = (
                "intermediate" if code is not None and 0x20 <= code <= 0x2F else "text"
            )

    def feed(self, content, now):
        output = bytearray(self.expire(now))
        reported = False
        for code, raw in self._units.feed(content):
            starts = self._state == "text" and code == 0x1B
            self._track(code)
            if starts:
                self._held.extend(raw)
                self._expires = now + _FACTORY_FRAME_SECONDS
                continue
            if self._held:
                size = len(self._held)
                if size < len(_FACTORY_PREFIX):
                    keep = raw == _FACTORY_PREFIX[size : size + 1]
                elif code == 7:
                    ident = bytes(self._held[len(_FACTORY_PREFIX) :])
                    if _FACTORY_ID.fullmatch(ident) and not _FACTORY_OWNED_ID.fullmatch(
                        ident.partition(b":")[0]
                    ):
                        self._held.clear()
                        if not reported:
                            yield bytes(output), ident.decode("ascii")
                            output.clear()
                            reported = True
                        continue
                    keep = False
                else:
                    keep = (
                        size < len(_FACTORY_PREFIX) + 147
                        and len(raw) == 1
                        and raw
                        in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-:"
                    )
                if keep:
                    self._held.extend(raw)
                    continue
                output.extend(self._release())
            output.extend(raw)
        if output:
            yield bytes(output), None


class _UserInput:
    """Remember when the user last pressed a key or clicked in the host terminal.

    The terminal also sends bytes nobody typed, some on request of the guest:
    replies to queries, focus and size reports and mouse motion. None count.
    """

    def __init__(self):
        self._units = host_drop_input._Units()
        self._state = "text"
        self._params = ""
        self._intermediate = self._paste = self._adrift = False
        self._quiet_since = None
        self._acted = -float("inf")

    def quiet(self, now):
        """Note that nothing was waiting to be read at ``now``.

        A sequence arrives at once, so input that stayed idle ends an unfinished
        one. Time between reads proves nothing: a relay busy writing leaves the
        rest of a reply queued. What is unread stays queued, though, so two looks
        that find nothing, with no read between them, mean nothing arrived.
        """
        if self._quiet_since is None:
            self._quiet_since = now
        elif now - self._quiet_since >= _FACTORY_SEQUENCE_SECONDS:
            self._state = "text"
            self._paste = self._adrift = False

    def feed(self, content, now):
        self._quiet_since = None
        for code, _ in self._units.feed(content):
            if code is not None and self._press(code) and not self._adrift:
                self._acted = now

    def recent(self, now):
        return now - self._acted <= _FACTORY_INPUT_SECONDS

    def spend(self):
        """One press or click opens one menu."""
        self._acted = -float("inf")
        # The menu discarded input, so what comes next may start mid-reply.
        self._adrift, self._quiet_since = True, None

    def _press(self, code):
        state = self._state
        if state == "string":
            if code in (7, 0x9C):
                self._state = "text"
            elif code == 0x1B:
                self._state = "string-escape"
            elif code < 0x20:  # no reply holds one, so it was typed
                self._state = "text"
                return self._press(code)
            return False
        if state == "string-escape":
            self._state = "text" if code == ord("\\") else "string"
            return False
        if state.startswith("mouse"):  # button, column and row follow CSI M
            if state == "mouse":
                self._params = str(code - 32)
                self._state = "mouse-x"
                return False
            if state == "mouse-x":
                self._state = "mouse-y"
                return False
            self._state = "text"
            return self._click(int(self._params))
        if code == 0x1B:
            self._state = "escape"
            return False
        if 0x80 <= code <= 0x9F:  # an 8-bit control stands for ESC and a letter
            self._state = "escape"
            return self._press(code - 0x40)
        if state == "escape":
            if code == ord("["):
                self._state, self._params, self._intermediate = "csi", "", False
            elif code == ord("O"):
                self._state = "ss3"
            elif code in b"]P_^X":
                self._state = "string"
            elif 0x20 <= code <= 0x2F:
                self._state = "intermediate"
            else:  # Alt with a key
                self._state = "text"
                return code != ord("\\") and not self._paste
            return False
        if state == "intermediate":
            if not 0x20 <= code <= 0x2F:
                self._state = "text"
            return False
        if state == "ss3":
            self._state = "text"
            return 0x40 <= code <= 0x7E and not self._paste
        if state == "csi":
            if 0x30 <= code <= 0x3F:
                self._params = (self._params + chr(code))[:64]
                return False
            if 0x20 <= code <= 0x2F:
                self._intermediate = True
                return False
            self._state = "text"
            if 0x40 <= code <= 0x7E:
                return self._sequence(chr(code))
            return self._press(code)
        return not self._paste

    def _click(self, button):
        # 32 marks motion and 64 the wheel; button 3 is a release.
        return not button & 96 and button & 3 != 3 and not self._paste

    def _sequence(self, final):
        """Whether the control sequence just ended is a key press or a click."""
        if self._intermediate:
            return False
        prefix = self._params[:1] if self._params[:1] in ("<", "=", ">", "?") else ""
        fields = [field.split(":") for field in self._params[len(prefix) :].split(";")]

        def number(field, part=0):
            try:
                return int(fields[field][part])
            except (IndexError, ValueError):
                return None

        if final in "Mm":
            if prefix not in ("", "<"):
                return False
            if not self._params:
                if final == "M":
                    self._state = "mouse"
                return False
            button = number(0)
            if button is None or final != "M":
                return False
            return self._click(button if prefix else button - 32)
        if prefix:
            return False
        if final == "~" and number(0) in (200, 201):
            self._paste = number(0) == 200
            return False
        if self._paste or number(1, 1) == 3:  # pasted, or a key released
            return False
        if final == "u":
            return number(0) is not None
        # Not R, c, n, t, y, I or O: cursor, device, size, mode and focus reports.
        return final in "~ABCDEFHPQSZ"


def factory_terminal_available(input_fd, output_fd):
    """Factory prompts require the exact matching foreground host TTY pair."""
    try:
        group = os.getpgrp()
        return (
            os.isatty(input_fd)
            and os.isatty(output_fd)
            and os.fstat(input_fd).st_rdev == os.fstat(output_fd).st_rdev
            and os.tcgetpgrp(input_fd) == os.tcgetpgrp(output_fd) == group
        )
    except OSError:
        return False


class _HostRequest:
    def __init__(self, screen):
        self.screen, self.result = screen, None
        self.taken, self.done = threading.Event(), threading.Event()


class HostRequests:
    """One screen at a time that another thread asks the relay to draw on the
    host terminal. The relay takes it between reads, once it may pause the app.
    One not taken within ``wait`` seconds is withdrawn, so nothing appears long
    after it was asked for.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._request = None
        self._closed = False

    def show(self, screen, *, wait=5.0):
        """Run ``screen(terminal, deadline=…, cancelled=…)`` on the relay's thread.

        Returns what it returned, or None where it was not shown or failed.
        """
        request = _HostRequest(screen)
        with self._lock:
            if self._closed or self._request is not None:
                return None
            self._request = request
        if not request.taken.wait(wait):
            with self._lock:
                if not request.taken.is_set():
                    self._request = None
                    return None
        request.done.wait()
        return request.result

    def waiting(self):
        with self._lock:
            return self._request is not None and not self._request.taken.is_set()

    def run(self, hand_over):
        """The relay: ``hand_over`` gives the waiting screen the terminal."""
        with self._lock:
            request = self._request
            if request is None or request.taken.is_set():
                return
            request.taken.set()

        def screen(_session, terminal, *, deadline, cancelled):
            request.result = request.screen(
                terminal, deadline=deadline, cancelled=cancelled
            )

        try:
            hand_over(screen)
        finally:
            with self._lock:
                self._request = None
            request.done.set()

    def close(self):
        """The relay has ended: nothing more is shown."""
        with self._lock:
            self._closed = True
            request = self._request
            if request is not None and not request.taken.is_set():
                self._request = None
                request.taken.set()
                request.done.set()


class _FactoryTerminal:
    """Exact host descriptors, usable only within the synchronous handoff."""

    def __init__(self, input_fd, output_fd, deadline, stopped, idle_seconds=None):
        self._input = input_fd
        self._output = output_fd
        self._deadline = deadline
        self._idle_seconds = idle_seconds  # input moves the deadline this far out
        self._stopped = stopped
        self._active = True
        self._prompt_armed = False
        self._closed_by = None  # why it had to end while the user may be typing
        self._left = False  # by Ctrl-C or Ctrl-D

    def abandon(self, reason):
        """The menu has to end though the user did not end it."""
        self._closed_by = self._closed_by or reason

    def closing_reason(self):
        """Why ``hold`` is due, or None when the user ended the menu."""
        if self._left:
            return None
        if self._closed_by is None:
            if self._stopped():
                return "stopping"
            if time.monotonic() >= self._deadline:
                return "idle"
        return self._closed_by

    def hold(self, reason):
        """Say why the menu closed and wait for a deliberate Enter.

        What the user is typing must not reach OpenCode, so it is read and
        dropped until an Enter on an empty line follows a pause.
        """
        why = _FACTORY_CLOSED[reason].format(minutes=round(_FACTORY_IDLE_SECONDS / 60))
        output = memoryview(
            f"\r\n\r\nFactory closed: {why}.\r\n"
            "What you type is discarded. Press Enter to return to OpenCode. ".encode()
        )
        typed = until = None
        empty = True
        try:
            while factory_terminal_available(self._input, self._output):
                now = time.monotonic()
                if until is None and (reason == "stopping" or self._stopped()):
                    until = now + _FACTORY_LEAVING_SECONDS
                if until is not None and now >= until:
                    return
                readers = [] if typed is None else [self._input]
                writers = [self._output] if output else []
                ready, writable, _ = select.select(
                    readers, writers, [], _FACTORY_IO_SLICE
                )
                try:
                    if writable:
                        output = output[os.write(self._output, output) :]
                        if typed is None and not output:
                            termios.tcflush(self._input, termios.TCIFLUSH)
                            typed = time.monotonic()
                    if not ready:
                        continue
                    content = os.read(self._input, _FACTORY_LINE_LIMIT + 1)
                except BlockingIOError:
                    continue
                if not content:
                    return
                now = time.monotonic()
                # CR LF too, in case the terminal kept newline mode.
                enter = content in (b"\r", b"\n", b"\r\n")
                if enter and empty and now - typed >= _FACTORY_PAUSE_SECONDS:
                    return
                if enter:
                    output = memoryview(b"\r\nPress Enter on its own to return. ")
                typed, empty = now, content[-1:] in (b"\r", b"\n")
        except (OSError, termios.error):
            return  # the terminal is gone; its input is not forwarded either

    def cancelled(self):
        return (
            not self._active
            or time.monotonic() >= self._deadline
            or self._stopped()
            or not factory_terminal_available(self._input, self._output)
        )

    def size(self):
        """The host terminal's ``(columns, rows)``, for paging a host menu."""
        try:
            columns, rows = os.get_terminal_size(self._output)
        except OSError:
            columns = rows = 0
        return columns or 80, rows or 24

    def discard_typeahead(self):
        if self.cancelled():
            raise OSError("Factory host terminal is unavailable.")
        termios.tcflush(self._input, termios.TCIFLUSH)
        self._prompt_armed = True

    def _quiet(self, seconds, deadline, cancelled):
        """True once ``seconds`` pass without input, before the handoff ends."""
        until = time.monotonic() + seconds
        while not self.cancelled() and not cancelled():
            now = time.monotonic()
            if now >= min(deadline, self._deadline):
                break
            wait = max(0, min(until - now, _FACTORY_IO_SLICE))
            if select.select([self._input], [], [], wait)[0]:
                break
            if time.monotonic() >= until:
                return True
        return False

    def clear(self, *, deadline):
        """Draw again from the top of the screen instead of below the old copy."""
        self._send(b"\x1b[H\x1b[J", deadline)

    def _ready(self, deadline, cancelled, *, reading):
        while not self.cancelled() and not cancelled():
            remaining = min(deadline, self._deadline) - time.monotonic()
            if remaining <= 0:
                break
            readers = [self._input] if reading else []
            writers = [] if reading else [self._output]
            ready, writable, _ = select.select(
                readers, writers, [], min(remaining, _FACTORY_IO_SLICE)
            )
            if ready or writable:
                return (
                    not self.cancelled()
                    and not cancelled()
                    and time.monotonic() < deadline
                )
        return False

    def _ended(self, deadline):
        """Note why a line could not be read any longer."""
        if self._stopped():
            self.abandon("stopping")
        elif time.monotonic() >= min(deadline, self._deadline):
            self.abandon("idle")
        else:  # the caller's own reason: its window is closing
            self.abandon("stopping")

    def write(self, text, *, deadline):
        """Write host-provided plain UTF-8 text with raw-terminal newlines."""
        if any(not char.isprintable() and char not in "\n\t" for char in text):
            raise ValueError("Factory host terminal requires plain text.")
        self._send(text.replace("\n", "\r\n").encode("utf-8"), deadline)

    def _send(self, content, deadline):
        data = memoryview(content)
        while data:
            if not self._ready(deadline, lambda: False, reading=False):
                raise TimeoutError("Factory host terminal is unavailable.")
            try:
                count = os.write(self._output, data)
            except BlockingIOError:
                continue
            if not count:
                raise OSError("Factory host terminal is unavailable.")
            data = data[count:]

    def line(
        self, *, deadline, cancelled, prompt=None, echo=False, idle=None, paging=False
    ):
        """Read one UTF-8 line, including a normalized newline.

        A caller may supply the prompt here to flush typeahead immediately
        before displaying it. Callers writing their own prompt must flush
        immediately before that write. Only printable characters are echoed,
        and only on request. Invalid lines are drained, never split into
        further answers. Cursor keys are ignored; with ``paging``, PageUp or
        PageDown on an empty line returns at once as that key.

        ``idle`` is called about every two seconds while nothing is typed or
        waiting, so a caller can draw its screen and prompt again. Typeahead is
        flushed only before the first prompt. Once the menu has to end, this
        returns None at once, and ``hold`` says why.
        """
        if self._closed_by is not None:
            return None
        if prompt is not None:
            self.discard_typeahead()
            self.write(prompt, deadline=deadline)
        if not self._prompt_armed:
            return None
        self._prompt_armed = False
        answer = bytearray()
        key = bytearray()  # an escape sequence that may still become a key
        invalid = False
        shown = codecs.getincrementaldecoder("utf-8")("replace")
        while True:
            if idle is not None and not (answer or key or invalid):
                if self._quiet(_FACTORY_REFRESH_SECONDS, deadline, cancelled):
                    idle()
                    continue
            if not self._ready(deadline, cancelled, reading=True):
                self._ended(deadline)
                break
            try:
                chunk = os.read(self._input, _FACTORY_LINE_LIMIT + 1)
            except BlockingIOError:
                continue
            if not chunk:
                self._active = False
                return None
            if self._idle_seconds is not None:
                self._deadline = time.monotonic() + self._idle_seconds
            for value in chunk:
                if key:
                    candidate = bytes(key) + bytes((value,))
                    if _FACTORY_KEY.fullmatch(candidate):
                        key.clear()
                        page = candidate + b"\n"
                        if (
                            paging
                            and not (answer or invalid)
                            and page in (FACTORY_PAGE_UP, FACTORY_PAGE_DOWN)
                        ):
                            return page
                        continue
                    if len(candidate) <= 16 and _FACTORY_KEY_START.fullmatch(candidate):
                        key.append(value)
                        continue
                    key.clear()
                    invalid = True  # any other control sequence
                if value in (3, 4):  # Ctrl-C / Ctrl-D in the relay's raw mode.
                    self._active, self._left = False, True
                    return None
                if value in (10, 13):
                    if echo:
                        self._send(b"\r\n", deadline)
                    if self.cancelled() or cancelled() or time.monotonic() >= deadline:
                        self._ended(deadline)
                        return None
                    try:
                        text = answer.decode("utf-8")
                    except UnicodeError:
                        invalid = True
                    if invalid or (text and not text.isprintable()):
                        self.abandon("input")
                        return None
                    return bytes(answer) + b"\n"
                if invalid:
                    continue
                if value == 27:
                    key.append(value)
                    continue
                if value in (8, 127):
                    removed = bytearray()
                    while answer:
                        removed.insert(0, answer.pop())
                        if removed[0] & 0xC0 != 0x80:
                            break
                    if echo and removed:
                        char = removed.decode("utf-8", "replace")[0]
                        cells = 2 if unicodedata.east_asian_width(char) in "WF" else 1
                        self._send(b"\b \b" * cells, deadline)
                        shown.reset()
                elif value < 32 or len(answer) >= _FACTORY_LINE_LIMIT:
                    invalid = True
                else:
                    answer.append(value)
                    if echo:
                        char = shown.decode(bytes((value,)))
                        if char.isprintable() and char:
                            self._send(char.encode("utf-8"), deadline)
        return None


def _factory_open_on_host(
    callback,
    session_id,
    input_fd,
    output_fd,
    stopped,
    modes,
    opening="Opening Factory\u2026",
):
    terminal = _FactoryTerminal(
        input_fd,
        output_fd,
        time.monotonic() + _FACTORY_IDLE_SECONDS,
        stopped,
        _FACTORY_IDLE_SECONDS,
    )
    blocking = {fd: os.get_blocking(fd) for fd in (input_fd, output_fd)}
    input_safe = suspended = False
    try:
        for fd in blocking:
            os.set_blocking(fd, False)
        if not terminal.cancelled():
            suspended = True
            terminal._send(modes.suspend(), float("inf"))
            termios.tcflush(input_fd, termios.TCIFLUSH)
            # Checking the session takes seconds; do not leave the screen blank.
            terminal._send(f"{opening}\r\n".encode(), float("inf"))
            # The terminal ends the menu, through ``cancelled``, when it is idle.
            callback(
                session_id,
                terminal,
                deadline=float("inf"),
                cancelled=terminal.cancelled,
            )
    except Exception:
        # A caller failure must not display raw errors or break the native TUI.
        terminal.abandon("error")
    finally:
        try:
            reason = terminal.closing_reason()
            if suspended and reason is not None:
                terminal.hold(reason)
        finally:
            terminal._active = False
            try:
                if factory_terminal_available(input_fd, output_fd):
                    termios.tcflush(input_fd, termios.TCIFLUSH)
                    input_safe = True
            except (OSError, termios.error):
                pass
            finally:
                for fd, value in blocking.items():
                    os.set_blocking(fd, value)
            if suspended and input_safe:
                try:
                    write_all(output_fd, modes.resume())
                except OSError:
                    pass
    return input_safe


def write_all(fd, content):
    view = memoryview(content)
    while view:
        try:
            count = os.write(fd, view)
        except InterruptedError:
            continue
        view = view[count:]


def run_tui(
    command,
    *,
    env=None,
    input_fd=None,
    output_fd=None,
    refresh=1.0,
    show_loading=True,
    startup_logo=None,
    file_drops=None,
    preview_relay=None,
    preview_open=None,
    factory_open=None,
    factory_requests=None,
    cwd=None,
):
    """Preserve terminal queries/input/resize; stop drawing at first UI text.

    No background writer ever touches a running OpenCode screen. An optional
    ``factory_open(session_id, terminal, *, deadline, cancelled)`` may display
    a host menu while forwarding is paused. The frame is advisory; the caller
    owns verification and any consent. The synchronous callback must honor its
    monotonic deadline and cancellation predicate, including for non-TTY work.
    A menu that ends without the user ending it says why and keeps the terminal
    until a deliberate Enter, so nothing typed at it reaches the app.

    With ``factory_open``, ``factory_requests`` (a ``HostRequests``) lets another
    thread ask for a host screen. It takes the terminal the same way, and only
    where a menu could open: a key or click shortly before, and safe to draw.
    """
    input_fd = sys.stdin.fileno() if input_fd is None else input_fd
    output_fd = sys.stdout.fileno() if output_fd is None else output_fd
    interactive = os.isatty(input_fd) and os.isatty(output_fd)
    if file_drops is not None and not interactive:
        raise ValueError("Host file drops require interactive terminal input/output.")
    if preview_relay is not None and (not interactive or not callable(preview_open)):
        raise ValueError("Host preview opening requires an interactive terminal.")
    if factory_open is not None and not callable(factory_open):
        raise TypeError("Factory host opening requires a callback.")
    factory_frames = (
        _FactoryFrames()
        if factory_open is not None and factory_terminal_available(input_fd, output_fd)
        else None
    )
    host_modes = None if factory_frames is None else _HostModes()
    user_input = None if factory_frames is None else _UserInput()
    relay_errors = ()
    if preview_relay is not None:
        if __package__:
            from .file_preview_host import RelayError, safe_open_failure
            from .host_drop_input import PasteInput
        else:
            from file_preview_host import RelayError, safe_open_failure
            from host_drop_input import PasteInput
        relay_errors = (RelayError,)
    master = slave = None
    process = None
    old_terminal = None
    preview_failures = set()
    preview_framing_failed = False
    worker = pending_open = None
    clear_banner = None
    handlers = {}
    terminating = False
    try:
        if interactive:
            master, slave = pty.openpty()

            def resize(*_):
                try:
                    size = fcntl.ioctl(output_fd, termios.TIOCGWINSZ, b"\0" * 8)
                    fcntl.ioctl(master, termios.TIOCSWINSZ, size)
                except OSError:
                    pass

            resize()

            def shrink():
                """Change the size once so the app repaints its whole screen."""
                try:
                    size = fcntl.ioctl(output_fd, termios.TIOCGWINSZ, b"\0" * 8)
                    rows, *rest = struct.unpack("HHHH", size)
                    size = struct.pack("HHHH", max(rows - 1, 1), *rest)
                    fcntl.ioctl(master, termios.TIOCSWINSZ, size)
                except OSError:
                    pass

            # A separate session provides the same terminal semantics as a
            # directly attached podman exec. Acquire a controlling terminal.
            child_code = "import fcntl,os,sys,termios; os.setsid(); fcntl.ioctl(0,termios.TIOCSCTTY,0); os.execvp(sys.argv[1],sys.argv[1:])"
            process = subprocess.Popen(
                [sys.executable, "-I", "-S", "-B", "-c", child_code, *command],
                stdin=slave,
                stdout=slave,
                stderr=slave,
                env=env,
                cwd=cwd if cwd is not None else "/",
            )
            os.close(slave)
            slave = None
            old_terminal = termios.tcgetattr(input_fd)
            tty.setraw(input_fd)
            handlers[signal.SIGWINCH] = signal.signal(signal.SIGWINCH, resize)
        else:
            process = subprocess.Popen(
                command, env=env, **({"cwd": cwd} if cwd is not None else {})
            )
        handlers[signal.SIGINT] = signal.signal(signal.SIGINT, signal.SIG_IGN)

        def terminate(*_):
            nonlocal terminating
            terminating = True
            process.terminate()

        handlers[signal.SIGTERM] = signal.signal(signal.SIGTERM, terminate)
        if not interactive:
            return process.wait()

        detector = VisibleOutput()
        osc52_filter = host_drop_input.Osc52Filter()
        if file_drops is not None:
            file_drops.start()
        loading = show_loading and os.environ.get("TERM", "") not in ("", "dumb")
        badge = (
            startup_output.relay_badge(input_fd, output_fd, startup_logo)
            if loading
            else startup_output.Badge()
        )
        banner_row = 0
        mark_cleanup = ""
        started = time.monotonic()
        next_update = started
        stdin_open = True
        next_factory_open = started
        repaint_due = None

        def banner(clear=False):
            nonlocal banner_row, mark_cleanup
            try:
                size = os.get_terminal_size(output_fd)
            except OSError:
                return
            row = max(size.lines, 1)
            controls = "\x1b7" + mark_cleanup
            if banner_row and (clear or row != banner_row):
                controls += f"\x1b[{min(banner_row, row)};1H\x1b[2K"
            mark_cleanup = ""
            banner_row = 0
            if not clear:
                prefix = badge.fit(size.columns)
                text = (
                    "oc-box: Loading OpenCode, plugins and MCPs... "
                    f"{int(time.monotonic() - started)}s"
                )
                controls += (
                    f"\x1b[{row};1H\x1b[0m\x1b[2K"
                    + prefix.wire
                    + text[: max(size.columns - 1 - prefix.cells, 0)]
                )
                mark_cleanup = prefix.erase
                banner_row = row
            # Repaint badge and text together. DECSC/DECRC restore the cursor;
            # no launcher placement is left for the native app to erase.
            write_all(output_fd, (controls + "\x1b8").encode())

        def safe_to_paint():
            return (
                detector.safe_to_draw()
                and osc52_filter.safe_to_draw()
                and (file_drops is None or file_drops.safe_to_inject())
            )

        def clear_if_drawn():
            if banner_row and safe_to_paint():
                banner(clear=True)

        clear_banner = clear_if_drawn
        preview_input = None

        if preview_relay is not None:
            preview_input = (
                file_drops.input
                if file_drops is not None
                else PasteInput(lambda _: None)
            )

            preview_input.set_host_mouse(preview_relay.mouse, preview_relay.break_press)
            worker = ThreadPoolExecutor(
                max_workers=1, thread_name_prefix="oc-box-host-open"
            )

        def forward_native(output):
            nonlocal loading
            if preview_relay is not None:
                output = preview_relay.output_bytes(output)
            if file_drops is not None:
                output = file_drops.output_bytes(output)
            output = osc52_filter.feed(output)
            if (loading or factory_frames is not None) and detector.feed(output):
                loading = False
            if output:
                if host_modes is not None:
                    # Some terminals answer ENQ with text that looks typed.
                    output = output.replace(b"\x05", b"")
                    host_modes.feed(output)
                write_all(output_fd, output)

        def factory_stopped():
            return terminating or process.poll() is not None

        def may_hand_over():
            """Whether the app may be paused now for a host screen."""
            input_parser = file_drops.input if file_drops is not None else preview_input
            now = time.monotonic()
            return (
                stdin_open
                and now >= next_factory_open
                and user_input.recent(now)
                and not factory_stopped()
                and factory_terminal_available(input_fd, output_fd)
                and safe_to_paint()
                and (input_parser is None or input_parser.safe_to_pause())
            )

        def hand_over(screen, session_id=None, **options):
            nonlocal stdin_open, repaint_due, next_factory_open, paused_for_factory
            if preview_relay is not None:
                preview_relay.break_press()
            stdin_open = _factory_open_on_host(
                screen,
                session_id,
                input_fd,
                output_fd,
                factory_stopped,
                host_modes,
                **options,
            )
            shrink()
            user_input.spend()
            repaint_due = time.monotonic() + _FACTORY_REPAINT_SECONDS
            next_factory_open = time.monotonic() + _FACTORY_OPEN_COOLDOWN
            paused_for_factory = True

        while True:
            now = time.monotonic()
            if factory_frames is not None and (expired := factory_frames.expire(now)):
                clear_if_drawn()
                forward_native(expired)
            if file_drops is not None:
                private_output = file_drops.pending_output()
                if private_output:
                    if host_modes is not None:
                        host_modes.feed(private_output)
                    write_all(output_fd, private_output)
            if loading and now >= next_update and safe_to_paint():
                banner()
                next_update = now + refresh
            readers = [master] + ([input_fd] if stdin_open else [])
            wait = refresh
            if repaint_due is not None:
                wait = max(0, min(wait, repaint_due - now))
            ready, _, _ = select.select(readers, [], [], wait)
            if user_input is not None and input_fd not in ready:
                user_input.quiet(time.monotonic())
            if repaint_due is not None and time.monotonic() >= repaint_due:
                repaint_due = None
                resize()
            if preview_relay is not None:
                preview_relay.check()
            paused_for_factory = False
            if master in ready:
                try:
                    output = os.read(master, 65536)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    output = b""
                if not output:
                    clear_if_drawn()
                    if factory_frames is not None and (last := factory_frames.finish()):
                        forward_native(last)
                    trailing = b""
                    if preview_relay is not None:
                        trailing = preview_relay.finish_output()
                    if file_drops is not None:
                        if trailing:
                            trailing = file_drops.output_bytes(trailing)
                        trailing += file_drops.finish_output()
                    trailing = osc52_filter.feed(trailing) + osc52_filter.finish()
                    if trailing:
                        write_all(output_fd, trailing)
                    break
                # Clear in the previous, already-forwarded state. The Kitty
                # boundary advances while filtering the next chunk, even when
                # that chunk is still waiting to be written to the terminal.
                clear_if_drawn()
                if factory_frames is None:
                    forward_native(output)
                else:
                    for ordinary, session_id in factory_frames.feed(
                        output, time.monotonic()
                    ):
                        if ordinary:
                            forward_native(ordinary)
                        if session_id is not None and may_hand_over():
                            hand_over(factory_open, session_id)
            if (
                factory_requests is not None
                and factory_frames is not None
                and factory_requests.waiting()
                and may_hand_over()
            ):
                factory_requests.run(
                    lambda screen: hand_over(
                        screen, opening="Opening the apply confirmation\u2026"
                    )
                )
            if input_fd in ready and not paused_for_factory:
                content = os.read(input_fd, 65536)
                if content:
                    if user_input is not None:
                        user_input.feed(content, time.monotonic())
                    if file_drops is not None:
                        content = file_drops.input_bytes(content)
                    elif preview_relay is not None:
                        content = preview_input.feed(content)
                    write_all(master, content)
                else:
                    if file_drops is not None:
                        trailing = file_drops.finish_input()
                        if trailing:
                            write_all(master, trailing)
                    elif preview_relay is not None:
                        write_all(master, preview_input.finish())
                    stdin_open = False
            if preview_relay is not None:
                # A concurrently ready fresh click can supersede an old
                # arrival before handing it off to the opener worker.
                candidate = preview_relay.take()
                if pending_open is not None and pending_open.done():
                    if (error := pending_open.exception()) is not None:
                        preview_failures.add(safe_open_failure(error))
                    pending_open = None
                if (
                    candidate is not None
                    and pending_open is None
                    and stdin_open
                    and process.poll() is None
                ):
                    pending_open = worker.submit(preview_open, *candidate)
            if process.poll() is not None and not ready:
                break
        clear_if_drawn()
        return process.wait()
    except relay_errors:
        preview_framing_failed = True
        return 1
    finally:
        if factory_requests is not None:
            factory_requests.close()
        if clear_banner is not None:
            try:
                clear_banner()
            except OSError:
                pass
        if old_terminal is not None:
            termios.tcsetattr(input_fd, termios.TCSADRAIN, old_terminal)
        for sig, previous in handlers.items():
            signal.signal(sig, previous)
        for fd in (master, slave):
            if fd is not None:
                os.close(fd)
        if process and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if file_drops is not None:
            try:
                write_all(output_fd, file_drops.stop())
            except OSError:
                pass
        if preview_framing_failed:
            print(
                "oc-box: Host file transfer framing failed. No further opens "
                "will be accepted; an already submitted open can still finish.",
                file=sys.stderr,
            )
        elif preview_relay is not None and preview_relay.startup_unverified():
            print(
                "oc-box: Host file opening stayed off (native-hook-unverified). "
                "The native TUI hook did not confirm startup. If the owner predates "
                "this launcher, exit it normally and start it again.",
                file=sys.stderr,
            )
        if worker is not None:
            # A running worker can be inside an engine query or desktop
            # dispatch. Restore the TTY and reap its foreground client first.
            worker.shutdown(wait=True, cancel_futures=True)
            if pending_open is not None and not pending_open.cancelled():
                if (error := pending_open.exception()) is not None:
                    preview_failures.add(safe_open_failure(error))
        if preview_failures:
            print(
                "oc-box: A host file open was refused or did not complete "
                f"({', '.join(sorted(preview_failures))}).",
                file=sys.stderr,
            )

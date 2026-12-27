"""Transient text viewport for one independently authorized ManagerTerminal.

The same supervised host worker constructs the view before opening its exact
terminal, opens that terminal with the same initial dimensions, and exclusively
owns poll, resize, and close. No selection, admission, open, input, or detach
endpoint is provided here. Do not mix another reader or resize path into this
worker. The terminal's existing authority checks and revocation
apply even when output is idle; the supervisor still owns final detach.

Deliver at most one snapshot at a time to the original browser binding, with
bounded I/O and a fresh authority check at publication. This module has no
transport or display renderer. A snapshot is terminal screen data, not a
transcript, trustworthy UI, or proof of native readiness. Text can include
sensitive content printed by a program; render only as text, never markup,
links, a source of inputs, or instructions. Do not persist or log it.
"""

from dataclasses import dataclass
import json
import re
from time import monotonic
from unicodedata import category, combining, east_asian_width

if __package__:
    from . import tui_terminal
    from .web_manager_terminal import MAX_COLUMNS, MAX_READ, MAX_ROWS, ManagerTerminal
else:
    import tui_terminal
    from web_manager_terminal import MAX_COLUMNS, MAX_READ, MAX_ROWS, ManagerTerminal


MAX_CELL_CODEPOINTS = tui_terminal.MAX_CELL_CODEPOINTS
_DRAIN_SECONDS = 0.008  # Longest pass over waiting output before looking again.
# UTF-8 replacement, one prior partial UTF-8 character, and one released CSI.
_MAX_FILTERED_BYTES = 3 * (MAX_READ + 3) + 128
# Ceiling for the fixed schema in compact JSON, ensure_ascii=False, encoded
# as standalone UTF-8. Includes quotes/separators per cell and row, plus fields.
MAX_VIEWPORT_JSON_BYTES = (
    MAX_COLUMNS * MAX_ROWS * (4 * MAX_CELL_CODEPOINTS + 3) + MAX_ROWS * 3 + 256
)
_INVISIBLE = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
# Control characters other than Tab and Return, C1 included.
_PASTE_UNSAFE = re.compile("[\x00-\x08\x0a-\x0c\x0e-\x1f\x7f-\x9f]")


# Anything but text, its layout controls and colors. Searched for, never matched
# around, so that no output can make the pattern backtrack.
_UNPLAIN_OUTPUT = re.compile(
    "[\x00-\x07\x0e-\x1a\x1c-\x1f\x7f-\x9f]|\x1b(?!\\[[0-9;:]*m)"
)
_FEED_CHARS = 2048  # Output emulated between two authority checks.
_GATHER_CHARS = 64 * 1024  # Most output collected before keys are looked at.


def unseen_output(text, rows):
    """How much of the start of ``text`` scrolls off without ever being shown.

    Twice the screen's height in later lines pushes out everything before them,
    wherever the cursor was. Only plain output can be left out.
    """
    end = len(text)
    for _ in range(2 * rows + 1):
        end = text.rfind("\n", 0, end)
        if end < 0:
            return 0
    end += 1
    if text[end - 2 : end] != "\r\n" or _UNPLAIN_OUTPUT.search(text, 0, end):
        return 0
    return end


def paste_bytes(content, bracketed):
    """Pasted UTF-8 as terminal input.

    Line ends become Return. No other control character survives, so pasted text
    cannot end the bracket, send a signal or ask the client to detach.
    """
    text = content.decode("utf-8", "replace")
    text = text.replace("\r\n", "\r").replace("\n", "\r")
    data = _PASTE_UNSAFE.sub("", text).encode("utf-8")
    return b"\x1b[200~" + data + b"\x1b[201~" if bracketed and data else data


class TerminalViewError(RuntimeError):
    """Fixed viewport failure category; never contains terminal data."""


@dataclass(frozen=True, slots=True)
class ViewportCursor:
    column: int
    row: int
    visible: bool


@dataclass(frozen=True, slots=True, repr=False)
class TerminalViewport:
    """Exact screen geometry and a rows×columns matrix of bounded cell text.

    Coordinates are zero-based. A blank is " "; "" is an emulator wide-cell
    continuation/stub. An orphaned emulator stub becomes a blank. A delayed-wrap
    cursor is shown at the last column. Control/format characters are replaced,
    colors/styles are omitted, and only the active screen is projected. There
    is no scrollback or VT payload.
    """

    columns: int
    rows: int
    cursor: ViewportCursor
    cells: tuple[tuple[str, ...], ...]


def valid_viewport_size(columns, rows):
    return (
        type(columns) is int
        and type(rows) is int
        and 1 <= columns <= MAX_COLUMNS
        and 1 <= rows <= MAX_ROWS
    )


def _cell(value):
    if type(value) is not str:
        raise TypeError
    if value in (" ", ""):
        return value
    return "".join(
        "\ufffd" if category(char) in _INVISIBLE else char
        for char in value[:MAX_CELL_CODEPOINTS]
    )


def _wide_lead(value):
    return (
        bool(value)
        and east_asian_width(value[0]) in ("W", "F")
        and not category(value[0]).startswith("M")
    )


def _row(line, columns):
    previous = ""
    for column in range(columns):
        cell = _cell(line[column].data)
        if not cell and not _wide_lead(previous):
            # pyte can leave an empty stub after overwriting/deleting the
            # leading glyph. Never project it as a continuation of a blank
            # or narrow cell (or at the start of a row).
            cell = " "
        yield cell
        previous = cell


def encode_viewport(frame, columns, rows) -> bytes:
    """Serialize only the exact, bounded projection; do not log its contents."""
    if (
        not valid_viewport_size(columns, rows)
        or type(frame) is not TerminalViewport
        or not valid_viewport_size(frame.columns, frame.rows)
        or (frame.columns, frame.rows) != (columns, rows)
        or type(frame.cursor) is not ViewportCursor
        or type(frame.cells) is not tuple
        or len(frame.cells) != rows
    ):
        raise TerminalViewError("viewport-output-unavailable")
    cursor = frame.cursor
    if (
        type(cursor.column) is not int
        or not 0 <= cursor.column < columns
        or type(cursor.row) is not int
        or not 0 <= cursor.row < rows
        or type(cursor.visible) is not bool
    ):
        raise TerminalViewError("viewport-output-unavailable")
    for row in frame.cells:
        if type(row) is not tuple or len(row) != columns:
            raise TerminalViewError("viewport-output-unavailable")
        previous = ""
        for cell in row:
            if (
                type(cell) is not str
                or len(cell) > MAX_CELL_CODEPOINTS
                or (not cell and not _wide_lead(previous))
                or (cell != " " and any(category(char) in _INVISIBLE for char in cell))
            ):
                raise TerminalViewError("viewport-output-unavailable")
            previous = cell
    data = json.dumps(
        {
            "columns": columns,
            "rows": rows,
            "cursor": {
                "column": cursor.column,
                "row": cursor.row,
                "visible": cursor.visible,
            },
            "cells": frame.cells,
        },
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    if len(data) > MAX_VIEWPORT_JSON_BYTES:
        raise TerminalViewError("viewport-output-unavailable")
    return data


class _StdlibCell:
    __slots__ = ("data",)

    def __init__(self, data=" "):
        self.data = data


class _StdlibCursor:
    __slots__ = ("x", "y", "hidden")

    def __init__(self):
        self.x = 0
        self.y = 0
        self.hidden = False


class _StdlibRow(dict):
    blank = True  # Nothing drawn: clearing it again costs nothing.


class _StdlibScreen:
    """Minimal bounded VT100/ANSI character grid for stdlib-only live terminals."""

    def __init__(self, columns, rows):
        self.columns = columns
        self.lines = rows
        self.cursor = _StdlibCursor()
        self.buffer = {}
        self._top = 0
        self._bottom = rows - 1
        self._saved = None
        self._pending_wrap = False
        self.reset()

    def _blank_row(self):
        return _StdlibRow({col: _StdlibCell(" ") for col in range(self.columns)})

    def _cleared(self, row):
        old = self.buffer.get(row)
        if old is not None and old.blank and len(old) == self.columns:
            return old
        return self._blank_row()

    def reset(self):
        self.buffer = {row: self._cleared(row) for row in range(self.lines)}
        self.cursor.x = 0
        self.cursor.y = 0
        self.cursor.hidden = False
        self._top = 0
        self._bottom = self.lines - 1
        self._saved = None
        self._pending_wrap = False

    def resize(self, columns, rows):
        new_buf = {}
        for r in range(rows):
            old_row = self.buffer.get(r)
            new_row = {}
            for c in range(columns):
                cell = old_row.get(c) if old_row is not None else None
                new_row[c] = _StdlibCell(cell.data if cell is not None else " ")
            new_row = _StdlibRow(new_row)
            new_row.blank = old_row is None or old_row.blank
            new_buf[r] = new_row
        self.columns = columns
        self.lines = rows
        self.buffer = new_buf
        self._top = 0
        self._bottom = rows - 1
        self.cursor.x = min(self.cursor.x, columns - 1)
        self.cursor.y = min(self.cursor.y, rows - 1)
        self._pending_wrap = False

    def scroll_up(self, count=1):
        top, bottom = self._top, self._bottom
        count = max(1, min(count, bottom - top + 1))
        for r in range(top, bottom - count + 1):
            self.buffer[r] = self.buffer[r + count]
        for r in range(bottom - count + 1, bottom + 1):
            self.buffer[r] = self._blank_row()

    def scroll_down(self, count=1):
        top, bottom = self._top, self._bottom
        count = max(1, min(count, bottom - top + 1))
        for r in range(bottom, top + count - 1, -1):
            self.buffer[r] = self.buffer[r - count]
        for r in range(top, top + count):
            self.buffer[r] = self._blank_row()

    def linefeed(self):
        self._pending_wrap = False
        if self.cursor.y == self._bottom:
            self.scroll_up(1)
        elif self.cursor.y < self.lines - 1:
            self.cursor.y += 1

    def reverse_index(self):
        self._pending_wrap = False
        if self.cursor.y == self._top:
            self.scroll_down(1)
        elif self.cursor.y > 0:
            self.cursor.y -= 1

    def draw_char(self, ch):
        if combining(ch):
            if self.cursor.x > 0:
                px, py = self.cursor.x - 1, self.cursor.y
            elif self.cursor.y > 0:
                px, py = self.columns - 1, self.cursor.y - 1
            else:
                return
            cell = self.buffer[py][px]
            if len(cell.data) < MAX_CELL_CODEPOINTS:
                cell.data += ch
            return
        wide = east_asian_width(ch) in ("W", "F") and self.columns >= 2
        if self._pending_wrap:
            self.cursor.x = 0
            self.linefeed()
        if wide and self.cursor.x == self.columns - 1:
            self.buffer[self.cursor.y][self.cursor.x].data = " "
            self.cursor.x = 0
            self.linefeed()
        row = self.buffer[self.cursor.y]
        row.blank = False
        row[self.cursor.x].data = ch
        if wide:
            row[self.cursor.x + 1].data = ""
            if self.cursor.x + 2 >= self.columns:
                self.cursor.x = self.columns - 1
                self._pending_wrap = True
            else:
                self.cursor.x += 2
        else:
            if self.cursor.x + 1 >= self.columns:
                self._pending_wrap = True
            else:
                self.cursor.x += 1

    def erase_display(self, mode):
        self._pending_wrap = False
        if mode == 0:
            self.erase_line(0)
            for r in range(self.cursor.y + 1, self.lines):
                self.buffer[r] = self._cleared(r)
        elif mode == 1:
            for r in range(0, self.cursor.y):
                self.buffer[r] = self._cleared(r)
            self.erase_line(1)
        elif mode in (2, 3):
            for r in range(self.lines):
                self.buffer[r] = self._cleared(r)

    def erase_line(self, mode):
        self._pending_wrap = False
        row = self.buffer[self.cursor.y]
        if mode == 0:
            for c in range(self.cursor.x, self.columns):
                row[c].data = " "
        elif mode == 1:
            for c in range(0, min(self.cursor.x + 1, self.columns)):
                row[c].data = " "
        elif mode == 2:
            for c in range(self.columns):
                row[c].data = " "


class _StdlibTerminalEmulator:
    """Stdlib-only VT100/ANSI screen emulator fallback when pyte is absent."""

    def __init__(self, columns=80, rows=24):
        self.main = _StdlibScreen(columns, rows)
        self.alternate = _StdlibScreen(columns, rows)
        self.screen = self.main
        self.filter = tui_terminal.ControlFilter()
        self._state = "text"
        self._buf = ""
        self.bracketed_paste = False

    def resize(self, columns, rows):
        self.main.resize(columns, rows)
        self.alternate.resize(columns, rows)

    def feed(self, content):
        text = self.filter.feed(content)
        for ch in text:
            if self._state == "text":
                if ch == "\x1b":
                    self._state = "esc"
                    self._buf = ""
                elif ch == "\r":
                    self.screen.cursor.x = 0
                    self.screen._pending_wrap = False
                elif ch in ("\n", "\v", "\f"):
                    self.screen.linefeed()
                elif ch == "\b":
                    self.screen._pending_wrap = False
                    if self.screen.cursor.x > 0:
                        self.screen.cursor.x -= 1
                elif ch == "\t":
                    self.screen._pending_wrap = False
                    nxt = (self.screen.cursor.x // 8 + 1) * 8
                    self.screen.cursor.x = min(nxt, self.screen.columns - 1)
                elif ch >= " " and not "\x7f" <= ch <= "\x9f":
                    self.screen.draw_char(ch)
            elif self._state == "esc":
                if ch == "[":
                    self._state = "csi"
                    self._buf = ""
                elif ch in "()%#":
                    self._state = "charset"
                else:
                    self._handle_esc(ch)
                    self._state = "text"
            elif self._state == "charset":
                self._state = "text"
            elif self._state == "csi":
                if "@" <= ch <= "~":
                    self._handle_csi(self._buf, ch)
                    self._state = "text"
                    self._buf = ""
                elif len(self._buf) < 128 and " " <= ch <= "?":
                    self._buf += ch
                else:
                    self._state = "text"
                    self._buf = ""

    def _handle_esc(self, ch):
        scr = self.screen
        if ch == "7":
            scr._saved = (scr.cursor.x, scr.cursor.y)
        elif ch == "8" and scr._saved is not None:
            scr.cursor.x = min(scr._saved[0], scr.columns - 1)
            scr.cursor.y = min(scr._saved[1], scr.lines - 1)
            scr._pending_wrap = False
        elif ch == "D":
            scr.linefeed()
        elif ch == "E":
            scr.cursor.x = 0
            scr.linefeed()
        elif ch == "M":
            scr.reverse_index()
        elif ch == "c":
            self.main.reset()
            self.alternate.reset()
            self.screen = self.main

    def _handle_csi(self, raw_params, cmd):
        scr = self.screen
        private = raw_params.startswith("?")
        cleaned = raw_params[1:] if private else raw_params
        if cleaned and any(ch not in "0123456789;" for ch in cleaned):
            return
        params = [int(p) if p else 0 for p in cleaned.split(";")] if cleaned else []

        def p(index, default=1):
            val = params[index] if index < len(params) else 0
            return default if val == 0 else val

        if private:
            if cmd in ("h", "l"):
                enable = cmd == "h"
                for mode in params:
                    if mode == 25:
                        scr.cursor.hidden = not enable
                    elif mode == 2004:
                        self.bracketed_paste = enable
                    elif mode in (47, 1047, 1049):
                        if enable and self.screen is self.main:
                            if mode != 47:
                                self.alternate.reset()
                            self.screen = self.alternate
                        elif not enable:
                            self.screen = self.main
            return

        if cmd in ("H", "f"):
            row = max(0, min(scr.lines - 1, p(0, 1) - 1))
            col = max(0, min(scr.columns - 1, p(1, 1) - 1))
            scr.cursor.y = row
            scr.cursor.x = col
            scr._pending_wrap = False
        elif cmd == "A":
            scr.cursor.y = max(scr._top, scr.cursor.y - p(0, 1))
            scr._pending_wrap = False
        elif cmd == "B":
            scr.cursor.y = min(scr._bottom, scr.cursor.y + p(0, 1))
            scr._pending_wrap = False
        elif cmd == "C":
            scr.cursor.x = min(scr.columns - 1, scr.cursor.x + p(0, 1))
            scr._pending_wrap = False
        elif cmd == "D":
            scr.cursor.x = max(0, scr.cursor.x - p(0, 1))
            scr._pending_wrap = False
        elif cmd == "E":
            scr.cursor.x = 0
            scr.cursor.y = min(scr._bottom, scr.cursor.y + p(0, 1))
            scr._pending_wrap = False
        elif cmd == "F":
            scr.cursor.x = 0
            scr.cursor.y = max(scr._top, scr.cursor.y - p(0, 1))
            scr._pending_wrap = False
        elif cmd in ("G", "`"):
            scr.cursor.x = max(0, min(scr.columns - 1, p(0, 1) - 1))
            scr._pending_wrap = False
        elif cmd == "d":
            scr.cursor.y = max(0, min(scr.lines - 1, p(0, 1) - 1))
            scr._pending_wrap = False
        elif cmd == "J":
            scr.erase_display(params[0] if params else 0)
        elif cmd == "K":
            scr.erase_line(params[0] if params else 0)
        elif cmd == "L":
            n = min(p(0, 1), scr._bottom - scr.cursor.y + 1)
            if scr._top <= scr.cursor.y <= scr._bottom:
                for r in range(scr._bottom, scr.cursor.y + n - 1, -1):
                    scr.buffer[r] = scr.buffer[r - n]
                for r in range(scr.cursor.y, scr.cursor.y + n):
                    scr.buffer[r] = scr._blank_row()
            scr._pending_wrap = False
        elif cmd == "M":
            n = min(p(0, 1), scr._bottom - scr.cursor.y + 1)
            if scr._top <= scr.cursor.y <= scr._bottom:
                for r in range(scr.cursor.y, scr._bottom - n + 1):
                    scr.buffer[r] = scr.buffer[r + n]
                for r in range(scr._bottom - n + 1, scr._bottom + 1):
                    scr.buffer[r] = scr._blank_row()
            scr._pending_wrap = False
        elif cmd == "P":
            n = min(p(0, 1), scr.columns - scr.cursor.x)
            row = scr.buffer[scr.cursor.y]
            for c in range(scr.cursor.x, scr.columns - n):
                row[c].data = row[c + n].data
            for c in range(scr.columns - n, scr.columns):
                row[c].data = " "
            scr._pending_wrap = False
        elif cmd == "@":
            n = min(p(0, 1), scr.columns - scr.cursor.x)
            row = scr.buffer[scr.cursor.y]
            for c in range(scr.columns - 1, scr.cursor.x + n - 1, -1):
                row[c].data = row[c - n].data
            for c in range(scr.cursor.x, scr.cursor.x + n):
                row[c].data = " "
            scr._pending_wrap = False
        elif cmd == "X":
            n = min(p(0, 1), scr.columns - scr.cursor.x)
            row = scr.buffer[scr.cursor.y]
            for c in range(scr.cursor.x, scr.cursor.x + n):
                row[c].data = " "
            scr._pending_wrap = False
        elif cmd == "S":
            scr.scroll_up(p(0, 1))
        elif cmd == "T":
            scr.scroll_down(p(0, 1))
        elif cmd == "r":
            top = max(0, min(scr.lines - 1, p(0, 1) - 1))
            bottom = max(0, min(scr.lines - 1, p(1, scr.lines) - 1))
            if top < bottom:
                scr._top, scr._bottom = top, bottom
            scr.cursor.x = 0
            scr.cursor.y = 0
            scr._pending_wrap = False
        elif cmd == "s":
            scr._saved = (scr.cursor.x, scr.cursor.y)
        elif cmd == "u" and scr._saved is not None:
            scr.cursor.x = min(scr._saved[0], scr.columns - 1)
            scr.cursor.y = min(scr._saved[1], scr.lines - 1)
            scr._pending_wrap = False


class ManagerTerminalView:
    """Read/project one exact worker; no emulator callback can reply to its PTY.

    Missing optional emulator support refuses with ``viewport-unavailable``
    before the supervisor opens the worker. ``poll()`` returns a full snapshot
    on first active use, after a nonempty read, or after a local resize; None
    means no frame, not an attachment status. There is no retained snapshot.
    ``resize()`` can confirm only the worker's local resize and the emulator
    resize, never native dimensions. ``close()`` drops the view permanently,
    not the worker's lease; revoke the worker on lost browser authority.
    An unexpected read/projection/resize failure clears and revokes the view's
    worker, raises a fixed category, and leaves cleanup to that supervisor.
    """

    def __init__(
        self,
        worker: ManagerTerminal,
        *,
        columns: int = 80,
        rows: int = 24,
        allow_stdlib_fallback: bool = False,
    ):
        if type(worker) is not ManagerTerminal or worker.status.state != "new":
            raise TerminalViewError("viewport-worker-required")
        if not valid_viewport_size(columns, rows):
            raise TerminalViewError("viewport-invalid-size")
        factory = tui_terminal.TerminalEmulator
        emulator = None
        if factory is not None:
            try:
                # Both grids only: no retained scrollback and no output-driven
                # device status/attributes answers (send=None).
                emulator = factory(columns, rows, history=0, send=None)
            except Exception:
                pass
        if emulator is None and allow_stdlib_fallback is True:
            emulator = _StdlibTerminalEmulator(columns, rows)
        if emulator is None:
            raise TerminalViewError("viewport-unavailable")
        self._worker = worker
        self._emulator = emulator
        self._columns, self._rows = columns, rows
        self._dirty = True

    def close(self) -> None:
        emulator = self._emulator
        self._emulator = self._worker = None
        self._dirty = False
        if emulator is not None:
            # Drop visible/offscreen cell references even if the stream and
            # emulator still reference one another. Not a memory-erasure claim.
            try:
                emulator.main.buffer.clear()
                emulator.alternate.buffer.clear()
            except Exception:
                pass

    def _active(self):
        if self._worker is None:
            return False
        state = self._worker.check().state
        if state == "retired":
            self.close()
        return state == "local-client"

    def _unavailable(self):
        worker = self._worker
        self.close()
        if worker is not None:
            worker.revoke()
        raise TerminalViewError("viewport-output-unavailable")

    def _snapshot(self):
        screen = self._emulator.screen
        columns, rows = self._columns, self._rows
        if (screen.columns, screen.lines) != (columns, rows):
            raise ValueError
        x, y, hidden = screen.cursor.x, screen.cursor.y, screen.cursor.hidden
        if (
            type(x) is not int
            or type(y) is not int
            or type(hidden) is not bool
            or not 0 <= x <= columns
            or not 0 <= y < rows
        ):
            raise ValueError
        blank = (" ",) * columns
        cells = []
        for y_index in range(rows):
            line = screen.buffer.get(y_index)
            if line is None:
                cells.append(blank)
            else:
                cells.append(tuple(_row(line, columns)))
        return TerminalViewport(
            columns,
            rows,
            ViewportCursor(min(x, columns - 1), y, not hidden),
            tuple(cells),
        )

    @property
    def unpublished(self):
        return self._dirty

    @property
    def bracketed_paste(self):
        """Whether the program on screen asked for bracketed paste."""
        return getattr(self._emulator, "bracketed_paste", False) is True

    def _feed(self, text):
        if not text:
            return
        screen = self._emulator.screen
        # A scroll region keeps lines outside it, so then nothing is left out.
        region = getattr(screen, "margins", None) or (
            getattr(screen, "_top", 0),
            getattr(screen, "_bottom", self._rows - 1),
        )
        if tuple(region) == (0, self._rows - 1):
            skipped = unseen_output(text, self._rows)
            if skipped:
                # What is left out ends in a Return that the rest may rely on.
                text = "\r" + text[skipped:]
        # Costly sequences must not put off the next authority check for long.
        for at in range(0, len(text), _FEED_CHARS):
            if at and not self._active():
                return
            # TerminalEmulator applies the same bounded ControlFilter again;
            # raw VT does not cross the projection.
            self._emulator.feed(text[at : at + _FEED_CHARS].encode("utf-8"))
            self._dirty = True

    def _drain(self):
        end = monotonic() + _DRAIN_SECONDS
        waiting = []
        gathered = 0
        while self._active():
            filtered = self._worker.read(MAX_READ)
            if not self._active():
                break
            if type(filtered) is not str or len(filtered) > _MAX_FILTERED_BYTES:
                raise ValueError
            if filtered:
                if len(filtered.encode("utf-8")) > _MAX_FILTERED_BYTES:
                    raise ValueError
                waiting.append(filtered)
                gathered += len(filtered)
            # Gather plain output, which mostly need not be emulated at all.
            if (
                not self._worker.output_ready()
                or monotonic() >= end
                or gathered >= _GATHER_CHARS
                or _UNPLAIN_OUTPUT.search(filtered)
            ):
                self._feed("".join(waiting))
                return True
        return False

    def drain(self) -> None:
        """Keep the screen current without projecting it."""
        try:
            self._drain()
            return
        except Exception:
            pass
        self._unavailable()

    def _poll(self):
        if not self._drain() or not self._dirty:
            return None
        frame = self._snapshot()
        self._dirty = False
        return frame if self._active() else None

    def poll(self) -> TerminalViewport | None:
        try:
            return self._poll()
        except Exception:
            pass
        # Raise outside the catch; no private parser exception or frame is
        # retained as the public failure's context.
        self._unavailable()

    def _resize(self, columns, rows):
        if not self._active():
            return False
        accepted = self._worker.resize(columns, rows)
        if not self._active() or accepted is not True:
            return False
        self._emulator.resize(columns, rows)
        self._columns, self._rows = columns, rows
        self._dirty = True
        return self._active()

    def resize(self, columns: int, rows: int) -> bool:
        if not valid_viewport_size(columns, rows):
            raise TerminalViewError("viewport-invalid-size")
        try:
            return self._resize(columns, rows)
        except Exception:
            pass
        self._unavailable()

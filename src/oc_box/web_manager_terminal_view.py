"""Transient text viewport for one independently authorized ManagerTerminal.

The same supervised host worker constructs the view before opening its exact
terminal, opens that terminal with the same initial dimensions, and exclusively
owns poll, resize, and close. No selection, admission, open, input, or detach
endpoint is provided here. Do not mix another reader or resize path into this
worker. The terminal's existing authority checks and nonrenewable lifetime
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
from unicodedata import category, east_asian_width

if __package__:
    from . import tui_terminal
    from .web_manager_terminal import MAX_COLUMNS, MAX_READ, MAX_ROWS, ManagerTerminal
else:
    import tui_terminal
    from web_manager_terminal import MAX_COLUMNS, MAX_READ, MAX_ROWS, ManagerTerminal


MAX_CELL_CODEPOINTS = tui_terminal.MAX_CELL_CODEPOINTS
# UTF-8 replacement, one prior partial UTF-8 character, and one released CSI.
_MAX_FILTERED_BYTES = 3 * (MAX_READ + 3) + 128
# Ceiling for the fixed schema in compact JSON, ensure_ascii=False, encoded
# as standalone UTF-8. Includes quotes/separators per cell and row, plus fields.
MAX_VIEWPORT_JSON_BYTES = (
    MAX_COLUMNS * MAX_ROWS * (4 * MAX_CELL_CODEPOINTS + 3) + MAX_ROWS * 3 + 256
)
_INVISIBLE = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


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

    def __init__(self, worker: ManagerTerminal, *, columns: int = 80, rows: int = 24):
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

    def _poll(self):
        if not self._active():
            return None
        filtered = self._worker.read(MAX_READ)
        if not self._active():
            return None
        if type(filtered) is not str or len(filtered) > _MAX_FILTERED_BYTES:
            raise ValueError
        if filtered:
            data = filtered.encode("utf-8")
            if len(data) > _MAX_FILTERED_BYTES:
                raise ValueError
            # TerminalEmulator applies the same bounded ControlFilter again;
            # raw VT does not cross the projection.
            self._emulator.feed(data)
        elif not self._dirty:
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

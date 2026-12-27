// Mirrors TerminalViewport and its limits in web_manager_terminal_view.py.
export const maxColumns = 400;
export const maxRows = 160;
const maxCellCodePoints = 16;
// MAX_VIEWPORT_JSON_BYTES: compact UTF-8 snapshot only, not transport framing.
export const viewportByteLimit = maxColumns * maxRows * (4 * maxCellCodePoints + 3) + maxRows * 3 + 256;
const viewportFields = ["columns", "rows", "cursor", "cells"];
const cursorFields = ["column", "row", "visible"];
const unsafeText = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Bidi_Control}]/u;
// A stub is explicit geometry, not an instruction to guess Unicode width.
// Reject obvious non-leads (ASCII, marks); CSS clips within the declared span.
const nonLead = /^[\x20-\x7e\p{M}]/u;
const mounted = new WeakSet();

function dataValue(record, key) {
  const field = Object.getOwnPropertyDescriptor(record, key);
  if (!field?.enumerable || !Object.hasOwn(field, "value")) throw new TypeError();
  return field.value;
}

function fields(record, keys) {
  if (record === null || typeof record !== "object") throw new TypeError();
  const prototype = Object.getPrototypeOf(record);
  if ((prototype !== Object.prototype && prototype !== null) ||
      Reflect.ownKeys(record).length !== keys.length) throw new TypeError();
  return keys.map(key => dataValue(record, key));
}

function checkArray(array, length) {
  if (!Array.isArray(array) || Object.getPrototypeOf(array) !== Array.prototype ||
      Object.getOwnPropertyDescriptor(array, "length")?.value !== length ||
      Reflect.ownKeys(array).length !== length + 1) throw new TypeError();
}

function cellValue(row, column) {
  const value = dataValue(row, String(column));
  if (typeof value !== "string" || value.length > 2 * maxCellCodePoints ||
      unsafeText.test(value)) throw new TypeError();
  let count = 0;
  for (const _ of value) {
    if (++count > maxCellCodePoints) throw new TypeError();
  }
  return value;
}

function integer(value, minimum, maximum) {
  return Number.isInteger(value) && !Object.is(value, -0) && value >= minimum && value <= maximum;
}

function place(node, column, span) {
  node.style.gridColumn = `${column + 1} / span ${span}`;
  node.style.gridRow = "1";
}

function appendGlyph(document, line, text, column, span) {
  if (text === " ") return; // A blank occupies its grid track without a node.
  const glyph = document.createElement("span");
  glyph.className = "workspace-manager-terminal-cell";
  glyph.style.overflow = "hidden";
  glyph.style.minWidth = "0";
  glyph.style.unicodeBidi = "isolate";
  glyph.textContent = text;
  place(glyph, column, span);
  line.append(glyph);
}

function appendCursor(document, line, column) {
  const cursor = document.createElement("span");
  cursor.className = "workspace-manager-terminal-cursor";
  cursor.setAttribute("aria-hidden", "true");
  cursor.style.pointerEvents = "none";
  cursor.style.boxShadow = "inset 0 0 0 1px currentColor";
  place(cursor, column, 1);
  line.append(cursor);
}

function buildFrame(document, raw, expectedColumns, expectedRows) {
  const [columns, rows, cursor, cells] = fields(raw, viewportFields);
  if (!integer(columns, 1, maxColumns) || !integer(rows, 1, maxRows)) throw new TypeError();
  if ((expectedColumns !== undefined || expectedRows !== undefined) &&
      (columns !== expectedColumns || rows !== expectedRows)) throw new TypeError();
  const [cursorColumn, cursorRow, visible] = fields(cursor, cursorFields);
  if (!integer(cursorColumn, 0, columns - 1) || !integer(cursorRow, 0, rows - 1) ||
      typeof visible !== "boolean") throw new TypeError();
  checkArray(cells, rows);
  const fragment = document.createDocumentFragment();
  const text = [];
  const tracks = `repeat(${columns}, 1ch)`;
  for (let y = 0; y < rows; y++) {
    const row = dataValue(cells, String(y));
    checkArray(row, columns);
    const line = document.createElement("div");
    line.className = "workspace-manager-terminal-line";
    line.style.display = "grid";
    line.style.width = "max-content";
    line.style.gridTemplateColumns = tracks;
    line.style.gridTemplateRows = "1.25em";
    const values = Array.from({ length: columns }, (_, x) => cellValue(row, x));
    text.push(values);
    let lead = null;
    for (let x = 0; x < columns; x++) {
      const value = values[x];
      if (value === "") {
        // Never allow an orphan, consecutive stub, or an obviously narrow
        // leading cell to claim the next column. No span can cross a row.
        if (lead === null || nonLead.test(lead)) throw new TypeError();
        appendGlyph(document, line, lead, x - 1, 2);
        lead = null;
      } else {
        if (lead !== null) appendGlyph(document, line, lead, x - 1, 1);
        lead = value;
      }
    }
    if (lead !== null) appendGlyph(document, line, lead, columns - 1, 1);
    if (visible && y === cursorRow) appendCursor(document, line, cursorColumn);
    fragment.append(line);
  }
  return { fragment, cells: text };
}

const wordText = /[^\s"'`()[\]{}<>|;,]/u;

/** The selected cells as text: one line per row, without trailing blanks. */
function rangeText(cells, [startRow, startColumn], [endRow, endColumn]) {
  const lines = [];
  for (let row = startRow; row <= endRow; row++) {
    const from = row === startRow ? startColumn : 0;
    const to = row === endRow ? endColumn + 1 : cells[row].length;
    lines.push(cells[row].slice(from, to).join("").replace(/ +$/u, ""));
  }
  return lines.join("\n");
}

/**
 * Mount once in a dedicated empty div in the isolated manager. Only accepts
 * already-decoded, bounded TerminalViewport JSON from the caller's exact
 * authorized attempt. `render(frame)` replaces the visible screen and returns
 * true on success. Pass `render(frame, columns, rows)` to also require exact
 * geometry in the same validation pass. Invalid frames clear the display and
 * return false; no partial or older frame remains visible. `clear()` drops the
 * current screen; `destroy()` removes it permanently. Retains the cell text of
 * the shown frame only, for selection; no scrollback.
 *
 * This layer does not establish authority, freshness, terminal readiness or
 * cleanup. The caller must fence stale delivery and destroy on authority loss.
 * The display has no input or transport. A mouse selection is kept by cell, so
 * it survives repaints; `selectedText()` is for the user's own copy gesture and
 * nothing here touches the clipboard. Cell text is
 * literal, isolated, and clipped to the declared grid: glyphs unsupported by
 * the browser font may not display exactly as in the native terminal.
 */
export function createManagerTerminalViewport(mount) {
  if (mount?.localName !== "div" || mount.hasChildNodes() || mounted.has(mount)) {
    throw new TypeError("Manager terminal viewport requires a dedicated empty div.");
  }
  const document = mount.ownerDocument;
  const screen = document.createElement("div");
  screen.className = "workspace-manager-terminal-viewport";
  screen.setAttribute("role", "region");
  screen.setAttribute("aria-label", "Terminal viewport");
  screen.dir = "ltr";
  screen.style.unicodeBidi = "isolate";
  screen.style.fontFamily = "monospace";
  screen.style.fontSize = "0.875rem";
  screen.style.lineHeight = "1.25";
  screen.style.fontVariantLigatures = "none";
  screen.style.whiteSpace = "pre";
  screen.style.userSelect = "none";
  screen.style.overflow = "auto";
  screen.style.maxBlockSize = "min(70vh, 100%)";
  screen.hidden = true;
  mount.append(screen);
  mounted.add(mount);
  let destroyed = false;
  let painting = false;
  let revision = 0;
  let shown = null; // Cell text of the frame on screen.
  let selection = null; // {start, end, text}: [row, column] pairs and what they held.
  let drag = null; // {anchor, held}: painting waits while the user drags.
  let marks = [];

  function unmark() {
    for (const mark of marks) mark.remove();
    marks = [];
  }

  function mark() {
    unmark();
    if (selection === null || shown === null) return;
    const { start: [startRow, startColumn], end: [endRow, endColumn] } = selection;
    for (let row = startRow; row <= endRow; row++) {
      const from = row === startRow ? startColumn : 0;
      const span = (row === endRow ? endColumn + 1 : shown[row].length) - from;
      const node = document.createElement("span");
      node.className = "workspace-manager-terminal-selection";
      node.setAttribute("aria-hidden", "true");
      node.style.pointerEvents = "none";
      node.style.background = "rgba(120, 224, 230, 0.35)";
      place(node, from, span);
      screen.children[row].append(node);
      marks.push(node);
    }
  }

  // After a repaint, stay with the selected text if it scrolled up. Otherwise
  // drop the highlight; what was selected can still be copied.
  function follow() {
    if (selection === null || !selection.highlighted) return;
    const { start, end, text } = selection;
    for (let up = 0; up <= start[0]; up++) {
      const from = [start[0] - up, start[1]], to = [end[0] - up, end[1]];
      if (to[0] < shown.length && rangeText(shown, from, to) === text) {
        selection = { start: from, end: to, text, highlighted: true };
        mark();
        return;
      }
    }
    selection.highlighted = false;
    unmark();
  }

  function select(first, last) {
    const ordered = first[0] < last[0] || (first[0] === last[0] && first[1] <= last[1]);
    const [start, end] = ordered ? [first, last] : [last, first];
    selection = { start, end, text: rangeText(shown, start, end), highlighted: true };
    mark();
  }

  function clearSelection() {
    selection = null;
    unmark();
    endDrag();
  }

  function cellAt(event) {
    const first = screen.children[0]?.getBoundingClientRect?.();
    if (shown === null || !first?.height || !first.width) return null;
    const columns = shown[0].length;
    const bound = (value, count) => Math.min(count - 1, Math.max(0, Math.floor(value)));
    return [
      bound((event.clientY - first.top) / first.height, shown.length),
      bound((event.clientX - first.left) / (first.width / columns), columns),
    ];
  }

  function show(frame) {
    screen.replaceChildren(frame.fragment);
    screen.hidden = false;
    marks = [];
    if (shown !== null && (shown.length !== frame.cells.length || shown[0].length !== frame.cells[0].length)) {
      selection = null;
    }
    shown = frame.cells;
    follow();
  }

  function endDrag() {
    const ended = drag;
    drag = null;
    ended?.listeners.abort();
    if (ended?.held && !destroyed) show(ended.held);
  }

  // The owner of the terminal passes mouse presses on the display to this.
  function press(event) {
    if (event.isTrusted !== true || event.button !== 0 || destroyed) return;
    event.preventDefault(); // Keyboard focus stays on the terminal input.
    clearSelection();
    const cell = cellAt(event);
    if (cell === null) return;
    const [row, column] = cell;
    if (event.detail >= 3) {
      select([row, 0], [row, shown[row].length - 1]);
    } else if (event.detail === 2) {
      let from = column, to = column;
      if (!wordText.test(shown[row][column])) return;
      while (from > 0 && wordText.test(shown[row][from - 1] || "x")) from--;
      while (to + 1 < shown[row].length && wordText.test(shown[row][to + 1] || "x")) to++;
      select([row, from], [row, to]);
    } else {
      const listeners = new AbortController();
      drag = { anchor: cell, held: null, listeners };
      const options = { signal: listeners.signal };
      const owner = screen.ownerDocument;
      owner.addEventListener("mousemove", move => {
        if (!(move.buttons & 1)) return endDrag();
        const to = cellAt(move);
        if (to !== null && (selection !== null || to[0] !== drag.anchor[0] || to[1] !== drag.anchor[1])) {
          select(drag.anchor, to);
        }
      }, options);
      owner.addEventListener("mouseup", endDrag, options);
      owner.defaultView?.addEventListener?.("blur", endDrag, options);
    }
  }

  function clear() {
    revision++;
    screen.hidden = true;
    screen.replaceChildren();
    shown = selection = null;
    marks = [];
    drag?.listeners.abort();
    drag = null;
  }

  function render(frame, columns, rows) {
    if (destroyed || painting) return false;
    if (screen.parentNode !== mount) {
      clear();
      return false;
    }
    painting = true;
    try {
      const ticket = revision;
      const built = buildFrame(document, frame, columns, rows);
      if (destroyed || revision !== ticket) return false;
      if (screen.parentNode !== mount) {
        clear();
        return false;
      }
      // A drag holds the screen still; the newest frame is shown when it ends.
      if (drag !== null && built.cells.length === shown?.length && built.cells[0].length === shown[0].length) {
        drag.held = built;
        return true;
      }
      if (drag !== null) clearSelection();
      show(built);
      return true;
    } catch {
      // Do not surface or log frame contents or parser/DOM errors.
      clear();
      return false;
    } finally {
      painting = false;
    }
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    clear();
    screen.remove();
  }

  const selectedText = () => (destroyed ? "" : selection?.text ?? "");
  return Object.freeze({ render, clear, destroy, press, selectedText, clearSelection });
}

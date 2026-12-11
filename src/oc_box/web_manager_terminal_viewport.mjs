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
    let lead = null;
    for (let x = 0; x < columns; x++) {
      const text = cellValue(row, x);
      if (text === "") {
        // Never allow an orphan, consecutive stub, or an obviously narrow
        // leading cell to claim the next column. No span can cross a row.
        if (lead === null || nonLead.test(lead)) throw new TypeError();
        appendGlyph(document, line, lead, x - 1, 2);
        lead = null;
      } else {
        if (lead !== null) appendGlyph(document, line, lead, x - 1, 1);
        lead = text;
      }
    }
    if (lead !== null) appendGlyph(document, line, lead, columns - 1, 1);
    if (visible && y === cursorRow) appendCursor(document, line, cursorColumn);
    fragment.append(line);
  }
  return fragment;
}

/**
 * Mount once in a dedicated empty div in the isolated manager. Only accepts
 * already-decoded, bounded TerminalViewport JSON from the caller's exact
 * authorized attempt. `render(frame)` replaces the visible screen and returns
 * true on success. Pass `render(frame, columns, rows)` to also require exact
 * geometry in the same validation pass. Invalid frames clear the display and
 * return false; no partial or older frame remains visible. `clear()` drops the
 * current screen; `destroy()` removes it permanently. Retains neither frames
 * nor scrollback.
 *
 * This layer does not establish authority, freshness, terminal readiness or
 * cleanup. The caller must fence stale delivery and destroy on authority loss.
 * The display has no input, selection/copy feature, or transport. Cell text is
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
  screen.style.maxBlockSize = "min(60vh, 72px)";
  screen.hidden = true;
  mount.append(screen);
  mounted.add(mount);
  let destroyed = false;
  let painting = false;
  let revision = 0;

  function clear() {
    revision++;
    screen.hidden = true;
    screen.replaceChildren();
  }

  function render(frame, columns, rows) {
    if (destroyed || painting) return false;
    if (screen.parentNode !== mount) {
      clear();
      return false;
    }
    painting = true;
    try {
      clear();
      const ticket = revision;
      const fragment = buildFrame(document, frame, columns, rows);
      if (destroyed || revision !== ticket || screen.parentNode !== mount) return false;
      screen.append(fragment);
      screen.hidden = false;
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

  return Object.freeze({ render, clear, destroy });
}

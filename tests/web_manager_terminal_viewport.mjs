import assert from "node:assert/strict";
import test from "node:test";
import { createManagerTerminalViewport } from "../src/oc_box/web_manager_terminal_viewport.mjs";

// Renderer-only DOM fixture. No browser transport, host worker, or PTY.
class Element {
  constructor(document, tag) {
    this.ownerDocument = document;
    this.localName = tag;
    this.children = [];
    this.parentNode = null;
    this.style = Object.create(null);
    this.attributes = new Map();
    this.className = this.copy = "";
    this.hidden = false;
  }
  append(...nodes) {
    for (const node of nodes) {
      if (node.localName === "#fragment") this.append(...node.children);
      else {
        node.remove();
        this.children.push(node);
        node.parentNode = this;
      }
    }
  }
  remove() {
    if (this.parentNode === null) return;
    const siblings = this.parentNode.children;
    siblings.splice(siblings.indexOf(this), 1);
    this.parentNode = null;
  }
  replaceChildren(...nodes) {
    for (const child of this.children) child.parentNode = null;
    this.children = [];
    this.copy = "";
    this.append(...nodes);
  }
  setAttribute(name, value) { this.attributes.set(name, value); }
  hasChildNodes() { return this.children.length > 0 || this.copy !== ""; }
  set textContent(value) { this.replaceChildren(); this.copy = value; }
  get textContent() { return this.copy + this.children.map(node => node.textContent).join(""); }
  set innerHTML(_) { assert.fail("This display must never parse HTML."); }
  addEventListener() { assert.fail("This display must not bind input or clipboard handlers."); }
}

const frame = (cells, cursor = { column: 0, row: 0, visible: false }) => ({
  columns: cells[0].length, rows: cells.length, cursor, cells,
});
const row = (...cells) => frame([cells]);
const glyph = "workspace-manager-terminal-cell";
const caret = "workspace-manager-terminal-cursor";

function fixture() {
  const document = {
    createElement(tag) {
      assert.ok(["div", "span", "textarea", "iframe"].includes(tag), tag);
      return new Element(document, tag);
    },
    createDocumentFragment: () => new Element(document, "#fragment"),
  };
  const host = document.createElement("div");
  const draft = document.createElement("textarea");
  draft.value = "unsent draft";
  const native = document.createElement("iframe");
  native.setAttribute("src", "/existing-native");
  const mount = document.createElement("div");
  host.append(native, draft, mount);
  const viewport = createManagerTerminalViewport(mount);
  const screen = mount.children[0];
  return {
    document, host, native, draft, mount, viewport, screen,
    line(index) { return screen.children[index]; },
    glyphs(index) { return screen.children[index].children.filter(node => node.className === glyph); },
    cursors() { return screen.children.flatMap(line => line.children.filter(node => node.className === caret)); },
  };
}

test("renderer mounts only a dedicated inactive display and never alters native siblings", () => {
  const f = fixture();
  assert.ok(Object.isFrozen(f.viewport));
  assert.deepEqual(Object.keys(f.viewport), ["render", "clear", "destroy", "press", "selectedText", "clearSelection"]);
  assert.ok(f.screen.hidden);
  assert.deepEqual(f.screen.children, []);
  assert.deepEqual(Object.fromEntries(f.screen.attributes), { role: "region", "aria-label": "Terminal viewport" });
  assert.equal(f.screen.dir, "ltr");
  assert.equal(f.screen.style.unicodeBidi, "isolate");
  assert.equal(f.screen.style.userSelect, "none");
  assert.throws(() => createManagerTerminalViewport(f.native), TypeError);
  assert.throws(() => createManagerTerminalViewport(f.mount), TypeError);
  const occupied = f.document.createElement("div");
  occupied.textContent = "Do not replace";
  assert.throws(() => createManagerTerminalViewport(occupied), TypeError);
  assert.equal(occupied.textContent, "Do not replace");
  f.viewport.destroy();
  assert.deepEqual(f.host.children, [f.native, f.draft, f.mount]);
  assert.equal(f.native.attributes.get("src"), "/existing-native");
  assert.equal(f.draft.value, "unsent draft");
  assert.throws(() => createManagerTerminalViewport(f.mount), TypeError);
});

test("renderer paints literal text with bounded grid spans and explicit cursor location", () => {
  const f = fixture();
  assert.equal(f.viewport.render(frame([
    [" ", "中", "", "e\u0301", "<script>", "https://x", "א"],
    ["A", " ", " ", "🙂", "", "<b>", " "],
  ], { column: 2, row: 0, visible: true })), true);
  assert.equal(f.screen.hidden, false);
  assert.equal(f.screen.children.length, 2);
  assert.equal(f.line(0).style.gridTemplateColumns, "repeat(7, 1ch)");
  assert.equal(f.line(1).style.gridTemplateColumns, "repeat(7, 1ch)");
  assert.deepEqual(f.glyphs(0).map(node => [node.textContent, node.style.gridColumn]), [
    ["中", "2 / span 2"], ["e\u0301", "4 / span 1"], ["<script>", "5 / span 1"],
    ["https://x", "6 / span 1"], ["א", "7 / span 1"],
  ]);
  assert.deepEqual(f.glyphs(1).map(node => [node.textContent, node.style.gridColumn]), [
    ["A", "1 / span 1"], ["🙂", "4 / span 2"], ["<b>", "6 / span 1"],
  ]);
  for (const node of f.screen.children.flatMap(line => line.children).filter(node => node.className === glyph)) {
    assert.equal(node.localName, "span");
    assert.equal(node.children.length, 0);
    assert.equal(node.attributes.size, 0);
    assert.equal(node.style.unicodeBidi, "isolate");
    assert.equal(node.style.overflow, "hidden");
  }
  assert.equal(f.cursors().length, 1);
  const cursor = f.cursors()[0];
  assert.equal(cursor.parentNode, f.line(0));
  assert.equal(cursor.style.gridColumn, "3 / span 1"); // The trailing half is a valid cursor position.
  assert.equal(cursor.style.gridRow, "1");
  assert.equal(cursor.attributes.get("aria-hidden"), "true");
  assert.equal(cursor.textContent, "");
  assert.equal(f.viewport.render(frame([[" "]], { column: 0, row: 0, visible: true })), true);
  assert.equal(f.glyphs(0).length, 0);
  assert.equal(f.cursors().length, 1);
  assert.equal(f.cursors()[0].style.gridColumn, "1 / span 1");
  assert.equal(f.viewport.render(row(" ")), true);
  assert.equal(f.cursors().length, 0);
  assert.equal(f.screen.textContent, "");
});

test("renderer clips a glyph without a declared continuation and refuses ambiguous stub locations", () => {
  const f = fixture();
  assert.equal(f.viewport.render(row("中")), true);
  assert.equal(f.glyphs(0)[0].style.gridColumn, "1 / span 1");
  for (const invalid of [
    row("", "中"), row("中", "", ""), row(" ", ""), row("A", ""), row("\u0301", ""), row("1\uFE0F", ""),
    frame([[" ", "中"], ["", " "]]),
  ]) {
    assert.equal(f.viewport.render(row("前", "")), true);
    assert.equal(f.viewport.render(invalid), false);
    assert.ok(f.screen.hidden);
    assert.deepEqual(f.screen.children, []);
  }
});

test("renderer accepts exact maximum geometry and counts Unicode scalars, not UTF-16 code units", () => {
  const f = fixture();
  const rowOf = cell => Array(400).fill(cell);
  const matrix = Array.from({ length: 160 }, () => rowOf(" "));
  const maxCell = "🙂".repeat(16);
  matrix[159][398] = maxCell;
  matrix[159][399] = "";
  assert.equal(f.viewport.render(frame(matrix, { column: 399, row: 159, visible: true })), true);
  assert.equal(f.screen.children.length, 160);
  assert.equal(f.line(159).style.gridTemplateColumns, "repeat(400, 1ch)");
  assert.equal(f.glyphs(159)[0].textContent, maxCell);
  assert.equal(f.glyphs(159)[0].style.gridColumn, "399 / span 2");
  assert.equal(f.cursors()[0].style.gridColumn, "400 / span 1");
  for (const invalid of [
    { ...row("x"), columns: 401 }, { ...row("x"), rows: 161 },
    { ...row("x"), columns: 0 }, { ...row("x"), rows: true }, { ...row("x"), columns: "1" },
    { ...row("x"), rows: 1.5 }, { ...row("x"), columns: Infinity },
    row("é".repeat(17)), row("🙂".repeat(17)), row("🙂".repeat(16) + "x"),
  ]) {
    assert.equal(f.viewport.render(invalid), false);
    assert.ok(f.screen.hidden);
    assert.deepEqual(f.screen.children, []);
  }
});

test("renderer refuses control/bidi data, raw VT or JSON text, and nonliteral cell types", () => {
  const f = fixture();
  for (const cell of [
    "\x1b[31m", "\x9d52;c;x", "\x00", "\x7f", "\x85", "\b", "\t", "\n", "\r",
    "\u2028", "\u2029", "\u200d", "\u202e", "\u202a", "\u2066", "\u2069", "\u061c", "\ud800", "\udc00",
    {}, 1, null, ["x"], new String("x"),
  ]) {
    assert.equal(f.viewport.render(row("previous")), true);
    assert.equal(f.viewport.render(frame([["safe"], [cell]])), false);
    assert.ok(f.screen.hidden);
    assert.equal(f.screen.textContent, "");
  }
  assert.equal(f.viewport.render("\x1b[35m"), false);
  assert.equal(f.viewport.render(JSON.stringify(row("x"))), false);
});

test("renderer requires exact own data fields and dense rows without invoking accessors", () => {
  const f = fixture();
  let getterRead = false;
  const getter = () => { getterRead = true; return "x"; };
  const good = row("x");
  const trapFrame = Object.defineProperty({ ...good }, "cells", { get: getter });
  const trapCursor = Object.defineProperty({ ...good.cursor }, "visible", { get: getter });
  const trapCell = Object.defineProperty(["x"], "0", { get: getter });
  const extraCell = Object.assign(["x"], { path: "/not-a-terminal-field" });
  class ForeignRow extends Array {}
  for (const bad of [
    null, undefined, [], { ...good, native_ready: true }, { ...good, [Symbol()]: true }, Object.create(good),
    trapFrame, { ...good, cursor: trapCursor }, { ...good, cursor: { ...good.cursor, visible: 1 } },
    { ...good, cursor: { ...good.cursor, marker: "" } }, { ...good, cursor: { ...good.cursor, row: 1 } },
    { ...good, cursor: { ...good.cursor, column: 1 } }, { ...good, cursor: { ...good.cursor, column: -0 } },
    { ...good, cursor: { ...good.cursor, row: -1 } }, { ...good, cursor: { ...good.cursor, row: 0.5 } },
    { ...good, cells: Array(1) }, { ...good, cells: [Array(1)] }, { ...good, cells: [trapCell] },
    { ...good, cells: [extraCell] }, { ...good, cells: [new ForeignRow("x")] },
    { ...good, cells: [["x"], ["y"]] }, { ...good, cells: [["x", "y"]] }, { ...good, cells: [[]] },
  ]) {
    assert.equal(f.viewport.render(bad), false);
    assert.ok(f.screen.hidden);
  }
  assert.equal(getterRead, false);
  const prototypeFree = Object.assign(Object.create(null), good, {
    cursor: Object.assign(Object.create(null), good.cursor),
  });
  assert.equal(f.viewport.render(prototypeFree), true);
});

test("renderer replaces, clears, and destroys transient output without retaining frame data", () => {
  const f = fixture();
  const first = row("old", " data");
  assert.equal(f.viewport.render(first), true);
  const oldLine = f.line(0);
  first.cells[0][0] = "/mutated";
  assert.equal(f.screen.textContent, "old data");
  assert.equal(f.viewport.render(row("new")), true);
  assert.equal(oldLine.parentNode, null);
  assert.equal(f.screen.textContent, "new");
  assert.equal(f.screen.children.length, 1);
  f.viewport.clear();
  assert.ok(f.screen.hidden);
  assert.deepEqual(f.screen.children, []);
  assert.equal(f.viewport.render(row("again")), true);
  f.viewport.destroy();
  f.viewport.destroy();
  f.viewport.clear();
  assert.equal(f.viewport.render(row("late")), false);
  assert.deepEqual(f.mount.children, []);
  assert.deepEqual(f.screen.children, []);
  assert.equal(f.draft.value, "unsent draft");
});

test("renderer discards a repaint interrupted by a clear or destroy", () => {
  for (const method of ["clear", "destroy"]) {
    const f = fixture();
    let attempts = 0;
    const props = new Proxy(row("stale"), {
      getOwnPropertyDescriptor(target, key) {
        if (key === "cells") {
          attempts++;
          assert.equal(f.viewport.render(row("reentrant")), false);
          f.viewport[method]();
        }
        return Object.getOwnPropertyDescriptor(target, key);
      },
    });
    assert.equal(f.viewport.render(props), false);
    assert.equal(attempts, 1);
    assert.ok(f.screen.hidden);
    assert.equal(f.screen.textContent, "");
    if (method === "destroy") assert.deepEqual(f.mount.children, []);
  }
});

test("renderer refuses to repaint a display moved outside its dedicated mount", () => {
  const f = fixture();
  assert.equal(f.viewport.render(row("old")), true);
  f.host.append(f.screen);
  assert.equal(f.viewport.render(row("late")), false);
  assert.ok(f.screen.hidden);
  assert.deepEqual(f.screen.children, []);
  f.viewport.destroy();
  assert.deepEqual(f.host.children, [f.native, f.draft, f.mount]);
});

function selectionFixture() {
  const f = fixture();
  const listeners = new Map();
  f.document.addEventListener = (type, fn, { signal }) => { listeners.set(type, { fn, signal }); };
  const emit = (type, event) => {
    const entry = listeners.get(type);
    if (entry && !entry.signal.aborted) entry.fn(event);
  };
  const create = f.document.createElement;
  f.document.createElement = tag => Object.assign(create(tag), {
    getBoundingClientRect() {
      return { top: this.parentNode.children.indexOf(this) * 20, left: 0, width: 100, height: 20 };
    },
  });
  const paint = (...lines) =>
    assert.equal(f.viewport.render(frame(lines.map(line => [...line.padEnd(10)]))), true);
  const at = (row, column) => ({ clientX: column * 10 + 5, clientY: row * 20 + 5, buttons: 1 });
  const press = (row, column, detail = 1) =>
    f.viewport.press({ isTrusted: true, button: 0, detail, preventDefault() {}, ...at(row, column) });
  const highlight = () => f.screen.children.flatMap((line, row) => line.children
    .filter(node => node.className === "workspace-manager-terminal-selection")
    .map(node => [row, node.style.gridColumn]));
  return { ...f, paint, press, highlight, move: (row, column) => emit("mousemove", at(row, column)),
    release: () => emit("mouseup", {}) };
}

test("a selection is kept by cell, follows scrolling and survives repaints", () => {
  const f = selectionFixture();
  f.paint("one", "alpha beta", "gamma");
  f.press(1, 6);
  f.move(2, 2);
  f.paint("one", "alpha beta", "changed"); // Held while the button is down.
  assert.equal(f.screen.textContent.includes("changed"), false);
  f.release();
  assert.equal(f.screen.textContent.includes("changed"), true);
  assert.equal(f.viewport.selectedText(), "beta\ngam");

  f.press(1, 0);
  f.move(1, 4);
  f.release();
  assert.equal(f.viewport.selectedText(), "alpha");
  assert.deepEqual(f.highlight(), [[1, "1 / span 5"]]);
  f.paint("alpha beta", "gamma", "new line");
  assert.deepEqual(f.highlight(), [[0, "1 / span 5"]]);
  f.paint("other", "output", "entirely");
  assert.deepEqual(f.highlight(), []);
  assert.equal(f.viewport.selectedText(), "alpha"); // Still what was selected.
  f.viewport.clearSelection();
  assert.equal(f.viewport.selectedText(), "");
});

test("double and triple click select a word and a line, a plain click nothing", () => {
  const f = selectionFixture();
  f.paint("say hello", "to all");
  f.press(0, 5, 2);
  assert.equal(f.viewport.selectedText(), "hello");
  f.press(1, 1, 3);
  assert.equal(f.viewport.selectedText(), "to all");
  f.press(0, 1);
  f.release();
  assert.equal(f.viewport.selectedText(), "");
  assert.deepEqual(f.highlight(), []);
});

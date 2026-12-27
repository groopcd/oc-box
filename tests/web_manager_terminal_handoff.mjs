import assert from "node:assert/strict";
import test from "node:test";
import { createManagerTerminalHandoff } from "../src/oc_box/web_manager_terminal_handoff.mjs";

// Two synthetic documents with DOM adoption semantics. No WindowProxy,
// window.open, browser profile, routes or native transport are exercised.
class Element {
  constructor(document, tag) {
    this.ownerDocument = document;
    this.localName = tag;
    this.parentNode = null;
    this.children = [];
    this.style = Object.create(null);
    this.hidden = false;
    this.className = this.copy = "";
  }
  adopt(document) {
    this.ownerDocument = document;
    for (const child of this.children) child.adopt(document);
  }
  append(...items) {
    for (const node of items) {
      if (node.localName === "#fragment") this.append(...node.children);
      else {
        node.remove();
        node.adopt(this.ownerDocument);
        node.parentNode = this;
        this.children.push(node);
      }
    }
    this.onappend?.();
  }
  remove() {
    if (this.parentNode === null) return;
    const siblings = this.parentNode.children;
    siblings.splice(siblings.indexOf(this), 1);
    this.parentNode = null;
  }
  replaceChildren(...items) {
    for (const child of this.children) child.parentNode = null;
    this.children = [];
    this.copy = "";
    this.append(...items);
  }
  hasChildNodes() { return this.children.length > 0 || this.copy !== ""; }
  get isConnected() { return this.parentNode !== null; }
  setAttribute() {}
  set textContent(value) { this.replaceChildren(); this.copy = value; }
  get textContent() { return this.copy + this.children.map(node => node.textContent).join(""); }
  set innerHTML(_) { assert.fail("Terminal output must be literal"); }
}

function document() {
  const doc = {};
  doc.createElement = tag => new Element(doc, tag);
  doc.createDocumentFragment = () => doc.createElement("#fragment");
  return doc;
}

function frame(columns = 80, rows = 24, text = "first") {
  return {
    columns, rows, cursor: { column: 0, row: 0, visible: true },
    cells: Array.from({ length: rows }, (_, row) => Array.from({ length: columns },
      (_, column) => row === 0 && column === 0 ? text : " ")),
  };
}

function fixture() {
  const main = document();
  const child = document();
  const root = main.createElement("section");
  const native = main.createElement("iframe");
  const draft = main.createElement("textarea");
  draft.textContent = "unsent draft";
  const binding = Object.freeze({ origin: "http://manager.fixture.localhost:8124", document: main, attempt: {} });
  const dock = Object.freeze({ binding, origin: binding.origin, document: main, slot: main.createElement("div") });
  root.append(native, draft, dock.slot);
  const live = new Map([[dock, dock]]);
  const retiring = new Map();
  const revoked = [];
  const eventProof = new WeakMap();
  const prepared = new Map();
  const calls = [];
  let observedManager = binding;
  let metrics = [960, 400, 8, 20];
  let time = 0;
  let measurements = 0;
  let lookedUp = 0;
  const transport = kind => (...args) => new Promise((resolve, reject) => {
    const options = args.pop();
    assert.ok(options.signal instanceof AbortSignal);
    calls.push({ kind, args, options, binding, resolve, reject });
  });
  const adapters = {
    observeManager: () => observedManager,
    observeSurface: surface => live.get(surface),
    observePrepared(ticket) { lookedUp++; return prepared.get(ticket); },
    revokeSurface(surface) {
      revoked.push(surface);
      assert.equal(flow.lease(), null); // Neither surface owns input during retirement.
      return retiring.get(surface)?.() === true;
    },
    verifyGesture(surface, kind, event) {
      const proof = eventProof.get(event);
      return proof?.surface === surface && proof.kind === kind && (kind !== "input" || proof.focus);
    },
    measure(surface) {
      assert.equal(surface.document, child);
      measurements++;
      return metrics;
    },
    now: () => time,
    send: transport("send"),
    paste: transport("paste"),
    resize: transport("resize"),
  };
  const flow = createManagerTerminalHandoff(binding, dock, adapters);
  const dockLease = flow.lease();
  return {
    binding, root, native, draft, dock, flow, dockLease, calls, live, retiring, revoked,
    viewportMount: dock.slot.children[0],
    invalidateManager() { observedManager = Object.freeze({ ...binding }); },
    tick(value) { time += value; },
    metrics(value) { metrics = value; },
    get measurements() { return measurements; },
    get lookedUp() { return lookedUp; },
    duplicate() {
      const competing = Object.freeze({ ...dock, slot: main.createElement("div") });
      live.set(competing, competing);
      return createManagerTerminalHandoff(binding, competing, adapters);
    },
    gesture(surface, kind, extra = {}) {
      const type = kind === "input" ? "keydown" : kind === "window-fit" ? "resize" : "click";
      const event = { type, isTrusted: true, currentTarget: surface.slot, eventPhase: 2, ...extra };
      eventProof.set(event, { surface, kind, focus: extra.focus !== false });
      return event;
    },
    setChild(ticket, changes = {}) {
      const proof = Object.freeze({
        binding, origin: binding.origin, document: child, slot: child.createElement("div"),
        ticket, windowProxy: {}, ...changes,
      });
      prepared.set(ticket, proof);
      live.set(proof, proof);
      return proof;
    },
    open() { assert.ok(flow.reportViewport(1, 0, frame())); },
    popout() {
      this.open();
      const ticket = flow.prepare(dockLease, this.gesture(dock, "prepare"));
      assert.ok(ticket);
      const proof = this.setChild(ticket);
      const lease = flow.move(ticket);
      assert.ok(lease);
      return { proof, lease };
    },
  };
}

test("one explicit trusted dock gesture reserves one move; blocked or expired popups keep the dock", async () => {
  const f = fixture();
  assert.equal(f.flow.move(undefined), null);
  assert.equal(f.flow.blocked(undefined), false);
  assert.equal(f.lookedUp, 0);
  assert.equal(f.flow.prepare(f.dockLease, f.gesture(f.dock, "prepare")), null); // No projected frame.
  f.open();
  assert.equal(f.flow.prepare(f.dockLease, { isTrusted: true, type: "click" }), null); // No proof.
  assert.equal(f.flow.prepare(f.dockLease, f.gesture(f.dock, "prepare", { isTrusted: false })), null);
  assert.equal(f.flow.prepare(f.dockLease, f.gesture(f.dock, "prepare", { eventPhase: 0 })), null);
  assert.equal(f.flow.prepare(f.dockLease, f.gesture(f.dock, "return")), null); // Wrong control.
  const click = f.gesture(f.dock, "prepare");
  const ticket = f.flow.prepare(f.dockLease, click);
  assert.ok(ticket);
  assert.deepEqual(Object.keys(ticket), []);
  assert.equal(f.flow.prepare(f.dockLease, f.gesture(f.dock, "prepare")), null);
  assert.equal(f.flow.input(f.dockLease, f.gesture(f.dock, "input"), Uint8Array.of(65)), false);
  assert.equal(f.flow.resizeDock(f.dockLease, f.gesture(f.dock, "dock-resize"), 90, 30), false);
  assert.equal(f.flow.blocked({}), false);
  assert.equal(f.flow.blocked(ticket), true);
  assert.equal(f.flow.move(ticket), null);
  assert.equal(f.flow.lease(), f.dockLease);
  assert.equal(f.flow.prepare(f.dockLease, click), null);
  const later = f.flow.prepare(f.dockLease, f.gesture(f.dock, "prepare"));
  const child = f.setChild(later);
  f.tick(3000);
  assert.equal(f.flow.move(later), null);
  assert.equal(f.flow.lease(), f.dockLease);
  assert.equal(child.slot.hasChildNodes(), false);
  assert.equal(f.dock.slot.textContent, "first");
  assert.deepEqual(f.root.children, [f.native, f.draft, f.dock.slot]);
  assert.equal(f.draft.textContent, "unsent draft");
  const update = f.flow.input(f.dockLease, f.gesture(f.dock, "input"), Uint8Array.of(65));
  f.calls[0].resolve(true);
  assert.equal(await update, true);
  assert.deepEqual(f.calls.map(call => call.kind), ["send"]);
});

test("the same original attempt cannot acquire a second arbiter, even after disposal", () => {
  const f = fixture();
  assert.throws(f.duplicate, TypeError);
  f.flow.destroy();
  assert.throws(f.duplicate, TypeError);
  assert.equal(f.dock.slot.hasChildNodes(), false);
  assert.deepEqual(f.calls, []);
});

test("move consumes only a verified exact-origin child proof, not another document behind the same WindowProxy", () => {
  for (const refusal of ["other attempt", "other origin", "prior ticket", "same window", "same document"]) {
    const f = fixture();
    f.open();
    const ticket = f.flow.prepare(f.dockLease, f.gesture(f.dock, "prepare"));
    let child;
    switch (refusal) {
      case "other attempt":
        child = f.setChild(ticket, { binding: Object.freeze({ ...f.binding, attempt: {} }) });
        break;
      case "other origin":
        child = f.setChild(ticket, { origin: "http://other.fixture.localhost:8124" });
        break;
      case "prior ticket":
        child = f.setChild(ticket, { ticket: {} });
        break;
      case "same window": {
        child = f.setChild(ticket);
        const newDocument = document();
        f.live.set(child, Object.freeze({ ...child, document: newDocument, slot: newDocument.createElement("div") }));
        break;
      }
      case "same document":
        child = f.setChild(ticket, { document: f.binding.document, slot: f.binding.document.createElement("div") });
        break;
    }
    assert.equal(f.flow.move(ticket), null);
    assert.equal(f.flow.move(ticket), null); // The attempted handoff was spent.
    assert.equal(f.lookedUp, 1);
    assert.equal(f.flow.lease(), f.dockLease);
    assert.equal(child.slot.hasChildNodes(), false);
    assert.equal(f.dock.slot.textContent, "first");
    assert.equal(f.calls.length, 0);
  }
});

test("move and explicit return adopt the one viewport without changing attempt, draft, or granting old input", async () => {
  const f = fixture();
  const { proof, lease } = f.popout();
  assert.equal(f.calls.length, 0); // No attach, resize or input from moving output.
  assert.deepEqual(proof.slot.children, [f.viewportMount]);
  assert.equal(f.dock.slot.hasChildNodes(), false);
  assert.equal(proof.slot.textContent, "first");
  assert.notEqual(lease, f.dockLease);
  assert.equal(f.flow.prepare(lease, f.gesture(proof, "prepare")), null);
  assert.equal(f.flow.resizeDock(lease, f.gesture(proof, "dock-resize"), 90, 30), false);
  assert.equal(f.flow.input(f.dockLease, f.gesture(f.dock, "input"), Uint8Array.of(65)), false);
  assert.equal(f.flow.input(lease, f.gesture(f.dock, "input"), Uint8Array.of(65)), false);
  assert.equal(f.flow.input(lease, f.gesture(proof, "input", { focus: false }), Uint8Array.of(65)), false);
  assert.equal(f.flow.input(lease, f.gesture(proof, "input", { currentTarget: null }), Uint8Array.of(65)), false);
  for (const paste of [{ type: "drop" }, { type: "beforeinput", inputType: "insertFromPaste" },
    { type: "beforeinput", inputType: "insertText", dataTransfer: {} }, { ctrlKey: true, key: "v" }]) {
    assert.equal(f.flow.input(lease, f.gesture(proof, "input", paste), Uint8Array.of(65)), false);
  }
  assert.equal(f.flow.input(lease, f.gesture(proof, "input"), new Uint8Array(65_537)), false);
  const bytes = Uint8Array.of(4, 66);
  const ime = f.gesture(proof, "input", { type: "compositionend" });
  const update = f.flow.input(lease, ime, bytes);
  bytes.fill(0);
  assert.deepEqual(f.calls[0].args, [Uint8Array.of(4, 66)]);
  assert.equal(f.calls[0].binding, f.binding);
  f.calls[0].resolve(true);
  assert.equal(await update, true);
  assert.equal(f.flow.input(lease, ime, bytes), false);
  assert.equal(f.flow.reportViewport(2, 0, frame(80, 24, "<b>literal</b>")), true);
  assert.equal(proof.slot.textContent, "<b>literal</b>");
  assert.equal(f.flow.returnToDock(lease, f.gesture(f.dock, "return")), null);
  const returned = f.flow.returnToDock(lease, f.gesture(proof, "return"));
  assert.ok(returned);
  assert.notEqual(returned, f.dockLease);
  assert.deepEqual(f.dock.slot.children, [f.viewportMount]);
  assert.equal(f.dock.slot.textContent, "<b>literal</b>");
  assert.equal(proof.slot.hasChildNodes(), false);
  assert.equal(f.flow.flushFit(lease), false);
  assert.equal(f.flow.input(lease, f.gesture(proof, "input"), Uint8Array.of(65)), false);
  assert.equal(f.flow.resizeDock(f.dockLease, f.gesture(f.dock, "dock-resize"), 90, 30), false);
  assert.equal(f.flow.lease(), returned);
  assert.deepEqual(f.root.children, [f.native, f.draft, f.dock.slot]);
  assert.equal(f.draft.textContent, "unsent draft");
  assert.deepEqual(f.calls.map(call => call.kind), ["send"]);
});

test("window fit clamps metrics, coalesces one fresh intent, and waits for the exact ack plus new frame", async () => {
  const f = fixture();
  const { proof, lease } = f.popout();
  assert.equal(f.flow.windowResized(lease, f.gesture(f.dock, "window-fit")), false);
  assert.equal(f.flow.windowResized(lease, f.gesture(proof, "window-fit", { isTrusted: false })), false);
  const first = f.flow.flushFit(lease);
  assert.deepEqual(f.calls[0].args, [120, 20]);
  assert.equal(f.calls[0].options.revision, 0);
  assert.equal(proof.slot.textContent, "first"); // The previous frame stays.
  assert.equal(f.flow.reportViewport(2, 0, frame()), false); // Prior in-flight geometry.
  const typed = f.flow.input(lease, f.gesture(proof, "input"), Uint8Array.of(65));
  f.metrics([64, 40, 8, 20]);
  const resizeEvent = f.gesture(proof, "window-fit");
  assert.equal(f.flow.windowResized(lease, resizeEvent), true);
  assert.equal(f.flow.windowResized(lease, resizeEvent), false);
  assert.equal(f.flow.windowResized(lease, f.gesture(proof, "window-fit")), true);
  assert.equal(f.flow.flushFit(lease), false);
  assert.equal(f.measurements, 1);
  f.calls[0].resolve(1);
  assert.equal(await first, true);
  assert.equal(f.flow.flushFit(lease), false); // Ack alone is not a projected frame.
  assert.equal(f.flow.reportViewport(3, 1, frame(120, 20, "confirmed")), true);
  assert.equal(proof.slot.textContent, "confirmed");
  assert.equal(f.calls.length, 2); // The key typed during the resize goes out now.
  assert.deepEqual(f.calls[1].args, [Uint8Array.of(65)]);
  f.calls[1].resolve(true);
  assert.equal(await typed, true);
  f.metrics([100_000, 100_000, 8, 20]);
  const later = f.flow.flushFit(lease);
  assert.deepEqual(f.calls[2].args, [400, 160]);
  assert.equal(f.calls[2].options.revision, 1);
  f.calls[2].resolve(2);
  assert.equal(await later, true);
  assert.equal(f.flow.reportViewport(4, 2, frame(400, 160, "large")), true);
  assert.equal(f.flow.flushFit(lease), false);
  f.metrics([Infinity, 400, 8, 20]);
  assert.equal(f.flow.windowResized(lease, f.gesture(proof, "window-fit")), true);
  assert.equal(f.flow.flushFit(lease), false);
  assert.equal(f.calls.length, 3);
});

test("exact surface retirement redocks the same viewport and keeps the in-flight resize", async () => {
  const f = fixture();
  const { proof, lease } = f.popout();
  const update = f.flow.flushFit(lease);
  assert.equal(f.flow.lease(), lease);
  f.live.delete(proof); // Observation says only that the old surface is unavailable.
  f.retiring.set(proof, () => true);
  const returned = f.flow.lease();
  assert.ok(returned);
  assert.notEqual(returned, f.dockLease);
  assert.notEqual(returned, lease);
  assert.deepEqual(f.dock.slot.children, [f.viewportMount]);
  assert.deepEqual(f.revoked, [proof]);
  assert.equal(proof.slot.hasChildNodes(), false);
  assert.equal(f.calls[0].options.signal.aborted, false);
  assert.equal(f.flow.input(returned, f.gesture(f.dock, "input"), Uint8Array.of(65)), false);
  f.calls[0].resolve(1);
  assert.equal(await update, true);
  assert.equal(f.flow.input(returned, f.gesture(f.dock, "input"), Uint8Array.of(65)), false);
  assert.equal(f.flow.reportViewport(2, 1, frame(120, 20, "returned")), true);
  assert.equal(f.flow.flushFit(lease), false);
  assert.equal(f.dock.slot.textContent, "returned");
  const send = f.flow.input(returned, f.gesture(f.dock, "input"), Uint8Array.of(65));
  f.calls[1].resolve(true);
  assert.equal(await send, true);
  assert.deepEqual(f.calls.map(call => call.kind), ["resize", "send"]);
});

const text = value => new TextEncoder().encode(value);
const sent = f => f.calls.map(call => new TextDecoder().decode(call.args[0]));
const next = async f => { f.calls.at(-1).resolve(true); await new Promise(setImmediate); };

test("keys typed during a delivery are all sent once, in order", async () => {
  const f = fixture();
  f.open();
  const refused = [];
  const results = [..."echo ok"].map(key =>
    f.flow.input(f.dockLease, f.gesture(f.dock, "input"), text(key), issue => refused.push(issue)));
  assert.deepEqual(sent(f), ["e"]);
  await next(f);
  assert.deepEqual(sent(f), ["e", "cho ok"]); // Waiting text shares one delivery.
  assert.equal(f.flow.view().operation, "input");
  await next(f);
  assert.equal(f.flow.view().operation, null);
  assert.deepEqual(await Promise.all(results), Array(7).fill(true));
  assert.deepEqual(refused, []);
  assert.equal(sent(f).join(""), "echo ok");
});

test("control keys that wait keep their own delivery", async () => {
  const f = fixture();
  f.open();
  for (const key of ["a", "\x1b", "j", "k", "\r", "l"]) {
    f.flow.input(f.dockLease, f.gesture(f.dock, "input"), text(key));
  }
  while (f.flow.view().operation !== null) await next(f);
  assert.deepEqual(sent(f), ["a", "\x1b", "jk", "\r", "l"]);
});

test("waiting keys are dropped, never sent, after a failed delivery or a move", async () => {
  const failed = fixture();
  failed.open();
  const first = failed.flow.input(failed.dockLease, failed.gesture(failed.dock, "input"), text("a"));
  failed.flow.input(failed.dockLease, failed.gesture(failed.dock, "input"), text("b"));
  failed.calls[0].resolve(false);
  assert.equal(await first, false);
  assert.deepEqual(sent(failed), ["a"]);
  assert.equal(failed.flow.lease(), null);

  const moved = fixture();
  const { proof, lease } = moved.popout();
  const delivering = moved.flow.input(lease, moved.gesture(proof, "input"), text("a"));
  moved.flow.input(lease, moved.gesture(proof, "input"), text("b"));
  assert.ok(moved.flow.returnToDock(lease, moved.gesture(proof, "return")));
  await next(moved);
  assert.equal(await delivering, true);
  assert.deepEqual(sent(moved), ["a"]);
  assert.equal(moved.flow.view().operation, null);
});

test("the waiting keys are bounded", async () => {
  const f = fixture();
  f.open();
  const refused = [];
  const type = bytes => f.flow.input(
    f.dockLease, f.gesture(f.dock, "input"), bytes, issue => refused.push(issue));
  type(text("a"));
  type(new Uint8Array(64 * 1024).fill(0x61));
  assert.equal(type(text("b")), false);
  assert.deepEqual(refused, ["busy"]);
});

test("keys typed during a resize wait for the new frame and are sent once", async () => {
  const f = fixture();
  f.open();
  const type = value => f.flow.input(f.dockLease, f.gesture(f.dock, "input"), text(value));
  const resized = f.flow.resizeDock(f.dockLease, f.gesture(f.dock, "dock-resize"), 100, 30);
  const typed = type("a");
  assert.equal(type("b"), typed);
  f.calls[0].resolve(1);
  assert.equal(await resized, true);
  assert.deepEqual(f.calls.map(call => call.kind), ["resize"]); // An ack is not a frame.
  assert.equal(f.flow.reportViewport(2, 1, frame(100, 30)), true);
  assert.deepEqual(f.calls.map(call => call.kind), ["resize", "send"]);
  assert.deepEqual(f.calls[1].args, [text("ab")]);
  f.calls[1].resolve(true);
  assert.equal(await typed, true);
});

test("keys waiting on a resize are dropped when their surface goes away", async () => {
  const f = fixture();
  const { proof, lease } = f.popout();
  const resized = f.flow.flushFit(lease);
  const typed = f.flow.input(lease, f.gesture(proof, "input"), text("a"));
  assert.ok(f.flow.returnToDock(lease, f.gesture(proof, "return")));
  f.calls[0].resolve(1);
  assert.equal(await resized, true);
  assert.equal(f.flow.reportViewport(2, 1, frame(120, 20)), true);
  assert.equal(await typed, true);
  assert.deepEqual(f.calls.map(call => call.kind), ["resize"]);
});

test("a paste goes to the host as a paste, in order with typed keys", async () => {
  const f = fixture();
  f.open();
  const type = (value, kind = "keydown") =>
    f.flow.input(f.dockLease, f.gesture(f.dock, "input", { type: kind }), text(value));
  const done = type("a");
  type("b");
  type("one\ntwo", "paste");
  type("c");
  type("d");
  for (const expected of [["send", "a"], ["send", "b"], ["paste", "one\ntwo"], ["send", "cd"]]) {
    const call = f.calls.at(-1);
    assert.deepEqual([call.kind, call.args[0]], [expected[0], text(expected[1])]);
    call.resolve(true);
    await new Promise(setImmediate);
  }
  assert.equal(await done, true);
});

test("Control+V is refused by letter, not by where Dvorak puts it", async () => {
  const f = fixture();
  f.open();
  const press = fields => f.flow.input(f.dockLease,
    f.gesture(f.dock, "input", { type: "keydown", ctrlKey: true, ...fields }), Uint8Array.of(11));
  assert.equal(press({ key: "v", code: "Period" }), false);
  assert.equal(press({ key: "\u043c", code: "KeyV" }), false);
  const sent = press({ key: "k", code: "KeyV" });
  assert.equal(f.calls.length, 1);
  f.calls[0].resolve(true);
  assert.equal(await sent, true);
});

test("return never replays input already submitted by the old surface", async () => {
  const f = fixture();
  const { proof, lease } = f.popout();
  const original = f.flow.input(lease, f.gesture(proof, "input"), Uint8Array.of(65));
  const returned = f.flow.returnToDock(lease, f.gesture(proof, "return"));
  const duringPending = f.gesture(f.dock, "input");
  assert.equal(f.flow.input(returned, duringPending, Uint8Array.of(66)), false);
  duringPending.currentTarget = null;
  f.calls[0].resolve(true);
  assert.equal(await original, true);
  assert.equal(f.flow.input(returned, duringPending, Uint8Array.of(66)), false);
  assert.equal(f.flow.flushFit(lease), false);
  assert.deepEqual(f.calls.map(call => call.args), [[Uint8Array.of(65)]]);
  assert.ok(f.flow.reportViewport(2, 0, frame(80, 24, "no replay")));
  assert.equal(f.dock.slot.textContent, "no replay");
});

test("unprovable retirement, lost manager proof, or uncertainty while adopting clears the only viewport", async () => {
  const f = fixture();
  const { proof, lease } = f.popout();
  const update = f.flow.input(lease, f.gesture(proof, "input"), Uint8Array.of(65));
  const newDocument = document();
  f.live.set(proof, Object.freeze({ ...proof, document: newDocument, slot: newDocument.createElement("div") }));
  assert.equal(f.flow.lease(), null);
  assert.deepEqual(f.revoked, [proof]);
  assert.equal(f.calls[0].options.signal.aborted, true);
  f.calls[0].resolve(true);
  assert.equal(await update, false);
  assert.equal(f.flow.reportViewport(2, 0, frame()), false);
  assert.equal(f.viewportMount.parentNode, null);
  assert.equal(f.viewportMount.textContent, "");

  const loss = fixture();
  loss.open();
  const ticket = loss.flow.prepare(loss.dockLease, loss.gesture(loss.dock, "prepare"));
  const target = loss.setChild(ticket);
  target.slot.onappend = () => {
    assert.equal(loss.flow.lease(), null);
    loss.invalidateManager();
  };
  assert.equal(loss.flow.move(ticket), null);
  assert.equal(loss.flow.lease(), null);
  assert.equal(target.slot.hasChildNodes(), false);
  assert.equal(loss.dock.slot.hasChildNodes(), false);
  assert.deepEqual(loss.calls, []);
});

test("a removed source mount or changed manager proof during retirement cannot redock", () => {
  for (const reason of ["source", "scope"]) {
    const f = fixture();
    const { proof } = f.popout();
    f.live.delete(proof);
    f.retiring.set(proof, () => {
      if (reason === "source") f.viewportMount.remove();
      else f.invalidateManager();
      return true;
    });
    assert.equal(f.flow.lease(), null);
    assert.deepEqual(f.revoked, [proof]);
    assert.equal(f.dock.slot.hasChildNodes(), false);
    assert.equal(f.viewportMount.textContent, "");
  }
});

test("retiring a child never retries or guesses the outcome of an in-flight input", async () => {
  for (const accepted of [true, false]) {
    const f = fixture();
    const { proof, lease } = f.popout();
    const sent = f.flow.input(lease, f.gesture(proof, "input"), Uint8Array.of(65));
    f.live.delete(proof);
    f.retiring.set(proof, () => true);
    const returned = f.flow.lease();
    assert.ok(returned);
    assert.equal(f.flow.input(returned, f.gesture(f.dock, "input"), Uint8Array.of(66)), false);
    assert.equal(f.flow.input(lease, f.gesture(proof, "input"), Uint8Array.of(65)), false);
    assert.equal(f.flow.windowResized(lease, f.gesture(proof, "window-fit")), false);
    assert.equal(f.calls[0].options.signal.aborted, false);
    f.calls[0].resolve(accepted);
    assert.equal(await sent, accepted);
    assert.equal(f.flow.lease(), accepted ? returned : null);
    assert.deepEqual(f.calls.map(call => call.args), [[Uint8Array.of(65)]]);
  }
});

test("uncertain resize delivery, premature or malformed host frames never reopen input", async () => {
  for (const mode of ["wrong ack", "premature", "wrong geometry", "replay", "invalid frame"]) {
    const f = fixture();
    const { proof, lease } = f.popout();
    const update = f.flow.flushFit(lease);
    if (mode === "premature" || mode === "replay") {
      assert.equal(f.flow.reportViewport(mode === "replay" ? 1 : 2, 1, frame(120, 20)), false);
      f.calls[0].resolve(1);
      assert.equal(await update, false);
    } else {
      f.calls[0].resolve(mode === "wrong ack" ? true : 1);
      assert.equal(await update, mode !== "wrong ack");
      if (mode === "wrong geometry") assert.equal(f.flow.reportViewport(2, 1, frame()), false);
      if (mode === "invalid frame") assert.equal(f.flow.reportViewport(2, 1, "\x1b[31m"), false);
    }
    assert.equal(f.calls[0].options.signal.aborted, true);
    assert.equal(f.flow.lease(), null);
    assert.equal(proof.slot.hasChildNodes(), false);
    assert.equal(f.flow.input(lease, f.gesture(proof, "input"), Uint8Array.of(65)), false);
    assert.equal(f.calls.length, 1);
  }
});

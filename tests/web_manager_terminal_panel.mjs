import assert from "node:assert/strict";
import test from "node:test";
import {
  createManagerTerminalPanel, createManagerTerminalTransport, mountTerminalInput, terminalKey,
} from "../src/oc_box/web_manager_terminal_panel.mjs";
import { viewportByteLimit } from "../src/oc_box/web_manager_terminal_viewport.mjs";

function wireFixture(timers = { setTimeout, clearTimeout }) {
  const origin = `http://manager.${"a".repeat(32)}.localhost:8124`;
  const nonce = Buffer.alloc(32, 1).toString("base64url");
  const sockets = [], fetches = [], signatures = [], frames = [], states = [];
  let releaseSocket;
  const opened = new Promise(resolve => { releaseSocket = resolve; });
  class WebSocket {
    static OPEN = 1;
    protocol = "oc-box.terminal.v1";
    extensions = "";
    readyState = 1;
    bufferedAmount = 0;
    listeners = new Map();
    writes = [];
    constructor(url, protocols) {
      Object.assign(this, { url, protocols });
      sockets.push(this);
      releaseSocket(this);
    }
    close() { this.closed = true; }
    addEventListener(name, callback, { signal }) { this.listeners.set(name, { callback, signal }); }
    emit(name, data) {
      const { callback, signal } = this.listeners.get(name);
      if (!signal.aborted) callback({ isTrusted: true, target: this, data });
    }
  }
  const window = {
    location: { origin }, WebSocket, btoa, atob, ...timers,
    async fetch(url, options) {
      fetches.push([url, options]);
      return {
        url, type: "basic", status: 200, redirected: false,
        headers: new Headers({ "content-type": "text/plain", "cache-control": "no-store", "content-length": "43" }),
        body: new ReadableStream({
          start(out) { out.enqueue(new Uint8Array(Buffer.from(nonce))); out.close(); },
        }),
      };
    },
  };
  const transport = createManagerTerminalTransport(window, {
    current: () => true,
    async sign(value) {
      signatures.push(value);
      return new Uint8Array(32).fill(value === undefined ? 2 : 3);
    },
  });
  WebSocket.prototype.send = function (data) { this.writes.push(Buffer.from(data)); };
  const lifecycle = new AbortController();
  const options = {
    signal: lifecycle.signal, viewportByteLimit,
    reportStatus(status) { states.push(status); },
    reportViewport(...frame) { frames.push(frame); return true; },
  };
  function record(kind, fields = [], data = "") {
    const tail = Buffer.from(data);
    const value = new Uint8Array(9 + fields.length * 8 + tail.length);
    const view = new DataView(value.buffer);
    view.setUint32(0, 0x4f4d5301);
    view.setUint8(4, kind);
    view.setUint32(5, value.byteLength - 9);
    fields.forEach((field, index) => view.setBigUint64(9 + 8 * index, BigInt(field)));
    value.set(tail, 9 + fields.length * 8);
    return value.buffer;
  }
  return { origin, nonce, sockets, fetches, signatures, transport, options, opened, frames, states,
    record, abort: () => lifecycle.abort() };
}

test("no timer is left to end an open terminal", async t => {
  const live = new Map();
  let next = 0;
  const f = wireFixture({
    setTimeout(callback, delay) { live.set(++next, { callback, delay }); return next; },
    clearTimeout(id) { live.delete(id); },
  });
  t.after(f.abort);
  const active = f.transport.requestAttach(f.options);
  const socket = await f.opened;
  socket.emit("open");
  socket.emit("message", f.record(1));
  socket.emit("message", f.record(2, [1, 0], '{"literal":1}'));
  assert.deepEqual([...live.values()], []);
  const input = f.transport.send(Uint8Array.of(97), { signal: f.options.signal });
  socket.emit("message", f.record(3, [1, 0]));
  assert.equal(await input, true);
  assert.deepEqual([...live.values()], []);
  assert.notEqual(socket.closed, true);
  f.abort();
  await assert.rejects(active, TypeError);
});

test("reviewed terminal sends a signed challenge and ordered commands on one fixed socket", async t => {
  const f = wireFixture();
  t.after(f.abort);
  assert.equal(f.fetches.length, 0);
  const active = f.transport.requestAttach(f.options);
  const socket = await f.opened;
  assert.equal(f.fetches.length, 1);
  const [url, request] = f.fetches[0];
  assert.equal(url, `${f.origin}/oc-box/studio/terminal/challenge`);
  assert.equal(request.credentials, "omit");
  assert.equal(request.method, "POST");
  assert.deepEqual(Buffer.from(request.body), Buffer.alloc(32, 2));
  assert.deepEqual(f.signatures.map(value => value && Buffer.from(value)), [undefined, Buffer.alloc(32, 1)]);
  assert.equal(socket.url, f.origin.replace(/^http:/, "ws:") + "/oc-box/studio/terminal");
  assert.deepEqual(socket.protocols, ["oc-box.terminal.v1", `oc-box.proof.${f.nonce}.${Buffer.alloc(32, 3).toString("base64url")}`]);
  socket.emit("open");
  socket.emit("message", f.record(1));
  socket.emit("message", f.record(2, [1, 0], '{"literal":1}'));
  assert.equal(f.states[0].state, "local-client");
  assert.deepEqual(f.frames, [[1, 0, { literal: 1 }]]);
  const signal = f.options.signal;
  assert.equal(f.transport.send(Uint8Array.of(0x1d), { signal }), false);
  const input = f.transport.send(Uint8Array.of(97), { signal });
  assert.equal(f.transport.send(Uint8Array.of(98), { signal }), false);
  assert.equal(socket.writes[0].toString("hex"), "4f4d540101000000000000000100000000000000000000000161");
  socket.emit("message", f.record(3, [1, 0]));
  assert.equal(await input, true);
  const resize = f.transport.resize(81, 24, { revision: 0, signal });
  assert.equal(socket.writes[1].toString("hex"), "4f4d540102000000000000000200000000000000000000000400510018");
  socket.emit("message", f.record(2, [2, 0], '{"stale":true}'));
  socket.emit("message", f.record(4, [2, 1], [0, 81, 0, 24]));
  assert.equal(await resize, 1);
  socket.emit("message", f.record(2, [3, 1], '{"literal":2}'));
  assert.deepEqual(f.frames, [[1, 0, { literal: 1 }], [3, 1, { literal: 2 }]]);
  socket.emit("message", f.record(5, [0], "\x01client-exited"));
  assert.deepEqual(await active, { state: "retired", reason: "client-exited", local_cleanup_confirmed: true });
  await assert.rejects(f.transport.requestAttach(f.options));
  assert.equal(f.sockets.length, 1);
  assert.equal(socket.writes.length, 2);
});

test("terminal transport refuses a malformed ack and does not reconnect or replay", async t => {
  const f = wireFixture();
  t.after(f.abort);
  const active = f.transport.requestAttach(f.options);
  const closed = assert.rejects(active);
  const socket = await f.opened;
  socket.emit("open");
  socket.emit("message", f.record(1));
  const input = assert.rejects(f.transport.send(Uint8Array.of(97), { signal: f.options.signal }));
  socket.emit("message", f.record(3, [2, 0]));
  await Promise.all([input, closed]);
  await assert.rejects(f.transport.requestAttach(f.options));
  assert.equal(socket.closed, true);
  assert.equal(f.sockets.length, 1);
  assert.equal(socket.writes.length, 1);
});

class FixtureEvent {
  constructor(type, target, isTrusted, fields) {
    Object.assign(this, { type, target, currentTarget: target, isTrusted, eventPhase: 2 }, fields);
  }
  preventDefault() { this.defaultPrevented = true; }
}

class Element {
  constructor(document, tag) {
    this.ownerDocument = document;
    this.localName = tag;
    this.children = [];
    this.parentNode = null;
    this.style = Object.create(null);
    this.attributes = new Map();
    this.listeners = new Map();
    this.capturedPointers = new Set();
    this.className = this.copy = this.value = "";
    this.disabled = this.hidden = false;
    if (tag === "details") this.open = false;
  }
  append(...nodes) {
    for (const node of nodes) {
      if (node.localName === "#fragment") this.append(...node.children);
      else {
        node.remove();
        node.adopt(this.ownerDocument);
        this.children.push(node);
        node.parentNode = this;
      }
    }
  }
  adopt(document) {
    this.ownerDocument = document;
    for (const child of this.children) child.adopt(document);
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
  hasChildNodes() { return this.children.length > 0 || this.copy !== ""; }
  contains(node) { return this.tree.includes(node); }
  querySelector(selector) {
    return selector === "textarea" ? this.tree.find(node => node.localName === "textarea") ?? null : null;
  }
  get childNodes() { return this.children; }
  get firstElementChild() { return this.children[0] ?? null; }
  get isConnected() { return this.localName === "#document" || this.parentNode?.isConnected === true; }
  setAttribute(name, value) { this.attributes.set(name, value); }
  set textContent(value) { this.replaceChildren(); this.copy = value; }
  get textContent() { return this.copy + this.children.map(node => node.textContent).join(""); }
  get valueAsNumber() { return this.value === "" ? NaN : Number(this.value); }
  set innerHTML(_) { assert.fail("This renderer must never parse HTML."); }
  get tree() { return [this, ...this.children.flatMap(child => child.tree)]; }
  addEventListener(type, fn) { this.listeners.set(type, fn); }
  dispatch(type, trusted = true, fields) {
    const event = new FixtureEvent(type, this, trusted, fields);
    this.listeners.get(type)?.(event);
    return event;
  }
  click(trusted = true) { this.dispatch("click", trusted); }
  focus() {
    for (let node = this; node; node = node.parentNode) if (node.hidden) return; // As in a browser.
    const prior = this.ownerDocument.activeElement;
    this.ownerDocument.activeElement = this;
    if (prior !== this) prior?.dispatch("blur");
  }
  setPointerCapture(id) { this.capturedPointers.add(id); }
  hasPointerCapture(id) { return this.capturedPointers.has(id); }
  releasePointerCapture(id) { this.capturedPointers.delete(id); }
  getBoundingClientRect() {
    if (this.measure) return this.measure();
    const match = /^repeat\((\d+), 1ch\)$/.exec(this.style.gridTemplateColumns);
    assert.ok(match, "only the fixed viewport tracks supply drag metrics");
    return { width: Number(match[1]) * 8, height: 17 };
  }
}

const request = "Request terminal attachment";
const withdraw = "Withdraw attachment request";
const detach = "Detach local client";
const resize = "Resize local client";
const popout = "Open in new window";
const status = (state, reason = null, local_cleanup_confirmed = null) => ({ state, reason, local_cleanup_confirmed });
const retirement = (reason = "detached", cleanup = true) => status("retired", reason, cleanup);
const failure = () => new Error("PRIVATE /host/path not for display");
const viewportClass = "workspace-manager-terminal-viewport";
const frame = (columns = 80, rows = 24, text = "first") => ({
  columns, rows, cursor: { column: 0, row: 0, visible: true },
  cells: Array.from({ length: rows }, (_, row) => Array.from({ length: columns },
    (_, column) => row === 0 && column === 0 ? text : " ")),
});

function fixture(inputOptions = {}) {
  let openCount = 0;
  let nextPopup = null;
  let pump = null;
  const soon = []; // The refocus callbacks, run only when a test asks.
  const origin = "http://manager.fixture.localhost:8124";
  const window = Object.assign(new EventTarget(), {
    Event: FixtureEvent, MouseEvent: FixtureEvent, KeyboardEvent: FixtureEvent, InputEvent: FixtureEvent, CompositionEvent: FixtureEvent, ClipboardEvent: FixtureEvent,
    origin, location: { origin }, navigator: { userActivation: { isActive: true } },
    open(url, target, features) {
      assert.deepEqual([url, target, features], ["about:blank", "_blank", "popup,width=800,height=480"]);
      openCount++;
      const popup = nextPopup;
      nextPopup = null;
      return popup;
    },
    setInterval(callback) {
      assert.equal(pump, null);
      pump = callback;
      return callback;
    },
    clearInterval(callback) {
      assert.equal(pump, callback);
      pump = null;
    },
    setTimeout: (callback, delay) => { // Deferred fits are not run by these tests.
      if (delay === 0 || delay === 150) soon.push(callback);
      return 1;
    },
    clearTimeout() {},
  });
  const document = {
    createElement: tag => new Element(document, tag),
    createDocumentFragment: () => new Element(document, "#fragment"),
    defaultView: window,
    activeElement: null,
    hasFocus: () => true,
  };
  window.top = window;
  window.document = document;
  const app = document.createElement("section");
  const native = document.createElement("iframe");
  const draft = document.createElement("textarea");
  native.setAttribute("src", "/existing-native");
  draft.value = "unsent draft";
  const mount = document.createElement("div");
  document.createElement("#document").append(app);
  app.append(native, draft, mount);
  const calls = [];
  const inputs = [];
  const adapter = (kind) => (...args) => {
    const options = args.pop();
    assert.ok(options.signal instanceof AbortSignal);
    if (kind === "requestAttach") {
      assert.deepEqual(Object.keys(options), ["signal", "viewportByteLimit", "reportStatus", "reportViewport"]);
      assert.equal(options.viewportByteLimit, 4_288_736);
    } else if (kind === "resize") {
      assert.deepEqual(Object.keys(options).sort(), ["revision", "signal"]);
      assert.ok(Number.isSafeInteger(options.revision));
    } else {
      assert.deepEqual(Object.keys(options), ["signal"]);
    }
    return new Promise((resolve, reject) => calls.push({ kind, args, options, resolve, reject }));
  };
  const opts = {
    requestAttach: adapter("requestAttach"), send: adapter("send"), paste: adapter("paste"), resize: adapter("resize"),
    detach: adapter("detach"),
    mountInput(surface, options) {
      assert.deepEqual(Object.keys(options), ["signal", "input", "copy"]);
      assert.ok(options.signal instanceof AbortSignal);
      if (surface.ownerDocument === document) assert.ok(surface.hidden);
      assert.equal(surface.children.length, 0);
      const control = surface.ownerDocument.createElement("textarea");
      surface.append(control);
      if (inputOptions.failMount) throw failure();
      const entry = { surface, control, submit: options.input, signal: options.signal, disposed: 0 };
      inputs.push(entry);
      return () => {
        entry.disposed++;
        if (inputOptions.failDispose) throw failure();
      };
    },
  };
  if (inputOptions.reattach) mount.dataset = { reattach: "true" };
  if (inputOptions.singleLifetime) {
    delete opts.detach;
    opts.singleLifetime = true;
  }
  const view = createManagerTerminalPanel(mount, opts);
  const find = (tag, text) => {
    const node = mount.tree.find(child => child.localName === tag && (text === undefined || child.textContent === text));
    assert.ok(node, `${tag} ${text ?? ""}`);
    return node;
  };
  const controls = label => find("label", label).children[1];
  const grip = () => mount.tree.find(child => child.attributes.get("aria-label") === "Resize terminal");
  return {
    app, mount, document, draft, native, view, calls, inputs, opts, find, controls, grip,
    preview() { return mount.tree.find(child => child.className === "workspace-manager-terminal-resize-preview"); },
    pointer(type, { trusted = true, control = grip(), ...fields } = {}) {
      return control.dispatch(type, trusted, {
        pointerId: 7, isPrimary: true, button: type === "pointermove" ? -1 : 0,
        buttons: type === "pointerup" ? 0 : 1, clientX: 100, clientY: 100, ...fields,
      });
    },
    click(label, trusted = true) { find("button", label).click(trusted); },
    notices() { return mount.tree.filter(node => node.attributes.get("role") === "status").map(node => node.textContent); },
    report(data) {
      // The unserved component only mounts in the original top-level window.
      const previous = globalThis.window;
      globalThis.window = window;
      try { calls[0].options.reportStatus(data); }
      finally {
        if (previous === undefined) delete globalThis.window;
        else globalThis.window = previous;
      }
    },
    get opens() { return openCount; },
    get pump() { return pump; },
    allowPopup() {
      const listeners = new Map();
      const popup = {
        Event: FixtureEvent, MouseEvent: FixtureEvent, KeyboardEvent: FixtureEvent, InputEvent: FixtureEvent, CompositionEvent: FixtureEvent, ClipboardEvent: FixtureEvent,
        origin, location: { href: "about:blank" }, opener: window, closed: false,
        close() { this.closed = true; },
        addEventListener(type, fn, { signal }) { listeners.set(type, { fn, signal }); },
        dispatch(type) {
          const listener = listeners.get(type);
          if (listener && !listener.signal.aborted) listener.fn(new FixtureEvent(type, this, true));
        },
      };
      const child = {
        createElement: tag => new Element(child, tag), defaultView: popup, activeElement: null,
        hasFocus: () => true,
      };
      child.documentElement = child.createElement("html");
      child.head = child.createElement("head");
      child.body = child.createElement("body");
      child.documentElement.append(child.head, child.body);
      child.createElement("#document").append(child.documentElement);
      popup.document = child;
      nextPopup = popup;
      return popup;
    },
    soon() { for (const callback of soon.splice(0)) callback(); },
    screen() { return mount.tree.find(child => child.className === viewportClass); },
    output(sequence, revision, data) { calls[0].options.reportViewport(sequence, revision, data); },
    start() { view.show("terminals"); find("button", request).click(); },
    open(project = true) {
      this.start();
      this.report(status("local-client"));
      if (project) this.output(1, 0, frame());
      return this.screen();
    },
    key(bytes, { entry = inputs[0], trusted = true, focused = true, type = "keydown", target, ...fields } = {}) {
      entry.control.ownerDocument.activeElement = focused ? entry.control : draft;
      const event = new FixtureEvent(type, target ?? entry.control, trusted, fields);
      entry.submit(event, bytes);
      return event;
    },
    async respond(value, call = calls.at(-1)) { call.resolve(value); await new Promise(setImmediate); },
    async reject(call = calls.at(-1)) { call.reject(failure()); await new Promise(setImmediate); },
    kinds() { return calls.map(call => call.kind); },
  };
}

test("closing the tab asks first only while a terminal is open", async () => {
  const asks = f => !f.document.defaultView.dispatchEvent(new Event("beforeunload", { cancelable: true }));
  const idle = fixture();
  idle.start();
  idle.report(status("new"));
  assert.equal(asks(idle), false);
  for (const [how, end] of Object.entries({
    "idle close": f => f.respond(retirement("idle")),
    "lost display": f => f.output(1, 0, frame()),
    "view closed": f => f.view.show(null),
    "panel destroyed": f => f.view.destroy(),
  })) {
    const f = fixture();
    f.open();
    assert.equal(asks(f), true, how);
    await end(f);
    assert.equal(asks(f), false, how);
  }
  const f = fixture();
  f.open();
  f.click(detach);
  assert.equal(asks(f), false, "detach");
});

test("mounting and showing controls are idle and do not touch the native frame or draft", () => {
  const f = fixture();
  assert.deepEqual(f.mount.children, []);
  f.view.show("terminals");
  f.view.show("terminals");
  f.click(request, false);
  f.click(withdraw);
  f.click(resize);
  f.click(popout);
  assert.deepEqual(f.calls, []);
  assert.equal(f.opens, 0);
  assert.deepEqual(f.inputs, []);
  assert.equal(f.screen(), undefined);
  assert.match(f.mount.textContent, /host-selected existing session terminal/);
  assert.doesNotMatch(f.mount.textContent, /approve on the host/i);
  assert.match(f.mount.textContent, /Do not enter passwords/);
  assert.equal(f.find("button", request).type, "button");
  assert.ok(f.mount.tree.some(node => node.className === "workspace-manager-toolbar"));
  assert.ok(f.mount.tree.filter(node => node.localName === "input").every(node => node.type === "number"));
  assert.throws(() => f.view.show("sessions"), TypeError);
  assert.throws(() => createManagerTerminalPanel(f.mount, f.opts), TypeError);
  f.view.show(null);
  assert.deepEqual(f.mount.children, []);
  assert.throws(() => createManagerTerminalPanel(f.mount, f.opts), TypeError);
  assert.deepEqual(f.app.children, [f.native, f.draft, f.mount]);
  assert.equal(f.native.attributes.get("src"), "/existing-native");
  assert.equal(f.draft.value, "unsent draft");
});

test("invalid mounts and missing components fail closed", () => {
  const f = fixture();
  const filled = f.document.createElement("div");
  filled.textContent = "Do not replace";
  assert.throws(() => createManagerTerminalPanel(filled, f.opts), TypeError);
  assert.equal(filled.textContent, "Do not replace");
  assert.throws(() => createManagerTerminalPanel(f.native, f.opts), TypeError);
  for (const key of Object.keys(f.opts)) {
    assert.throws(() => createManagerTerminalPanel(f.document.createElement("div"), { ...f.opts, [key]: null }),
      TypeError);
  }
  assert.deepEqual(f.calls, []);
});

test("one explicit host review request with no target or approval fields and honest spawn status", async () => {
  const f = fixture();
  f.start();
  f.click(request);
  assert.deepEqual(f.kinds(), ["requestAttach"]);
  assert.deepEqual(f.calls[0].args, []);
  assert.match(f.notices()[0], /terminal attachment from the host/);
  f.report(status("new"));
  assert.match(f.notices()[0], /no local client has spawned/);
  f.report(status("opening"));
  assert.match(f.notices()[0], /opening the local client/);
  assert.deepEqual(f.inputs, []);
  f.report(status("local-client"));
  f.report(status("local-client"));
  assert.equal(f.inputs.length, 1);
  assert.match(f.notices()[0], /spawned a local terminal client/);
  assert.match(f.notices()[0], /Native readiness and controller ownership are not verified/);
  const screen = f.screen();
  assert.ok(screen.hidden);
  assert.equal(screen.listeners.size, 0);
  assert.ok(f.inputs[0].surface.hidden);
  f.key(Uint8Array.of(65));
  f.click(resize);
  assert.deepEqual(f.kinds(), ["requestAttach"]);
  const snapshot = frame(80, 24, "<fixture>&");
  snapshot.cells[0].splice(1, 3, "中", "", "é");
  f.output(1, 0, snapshot);
  assert.equal(screen.hidden, false);
  assert.equal(screen.textContent, "<fixture>&中é");
  assert.equal(screen.children[0].children[1].style.gridColumn, "2 / span 2");
  assert.equal(screen.children[0].children.at(-1).className, "workspace-manager-terminal-cursor");
  assert.deepEqual(f.kinds(), ["requestAttach"]);
  assert.equal(f.inputs[0].surface.hidden, false);
  f.output(2, 0, frame(80, 24, "updated"));
  assert.equal(screen.textContent, "updated");
  await f.respond(retirement("client-exited"));
  assert.match(f.notices()[0], /local client exited.*confirmed local client cleanup only/);
  assert.match(f.notices()[0], /Native controller release was not verified/);
  assert.equal(f.inputs[0].disposed, 1);
  assert.deepEqual(f.inputs[0].surface.children, []);
  assert.equal(f.screen(), undefined);
  assert.equal(screen.textContent, "");
  assert.equal(f.draft.value, "unsent draft");
  f.click(request);
  assert.equal(f.calls.length, 1);
});

test("verified no-admission is distinct from transport loss or an invalid status", async () => {
  const refused = fixture();
  refused.start();
  await refused.respond(null);
  assert.match(refused.notices()[0], /host did not admit/);
  assert.deepEqual(refused.inputs, []);
  const lost = fixture();
  lost.start();
  await lost.reject();
  assert.match(lost.notices()[0], /Local retirement was not verified/);
  assert.doesNotMatch(lost.mount.textContent, /PRIVATE|\/host\/path/);
  for (const raw of ["local-client", null, { ...status("local-client"), native_ready: true },
    status("native-ready"), status("local-client", null, true), status("opening", "workspace-missing"),
    retirement("workspace-missing")]) {
    const f = fixture();
    f.start();
    f.report(raw);
    assert.deepEqual(f.inputs, []);
    assert.match(f.notices()[0], /Local retirement was not verified/);
    assert.ok(f.calls[0].options.signal.aborted);
  }
  const contradictory = fixture();
  contradictory.start();
  contradictory.report(status("opening"));
  await contradictory.respond(null);
  assert.match(contradictory.notices()[0], /Local retirement was not verified/);
  assert.doesNotMatch(contradictory.notices()[0], /did not admit/);
});

test("early, malformed, replayed and wrong-geometry frames fence and clear display/input", () => {
  const early = fixture();
  early.start();
  early.report(status("opening"));
  early.output(1, 0, frame());
  assert.ok(early.calls[0].options.signal.aborted);
  assert.deepEqual(early.inputs, []);
  for (const args of [
    [2, 0, "\x1b]52;c;PRIVATE\x07"], [2, 0, JSON.stringify(frame())],
    [2, 0, frame(80, 24, "\x9dPRIVATE")], [2, 0, frame(80, 24, "x".repeat(17))],
    [2, 0, { ...frame(), native_ready: true }], [2, 0, frame(81, 24)], [2, 0, frame(80, 23)],
    [2, 1, frame()], [2, -0, frame()], [1, 0, frame()], [0, 0, frame()],
    [2 ** 53, 0, frame()], [2, "0", frame()],
  ]) {
    const f = fixture();
    const screen = f.open();
    assert.equal(screen.textContent, "first");
    f.output(...args);
    f.output(3, 0, frame(80, 24, "stale"));
    f.report(status("opening"));
    f.key(Uint8Array.of(65));
    assert.deepEqual(f.kinds(), ["requestAttach"]);
    assert.equal(f.inputs[0].disposed, 1);
    assert.match(f.notices()[0], /Local retirement was not verified/);
    assert.doesNotMatch(f.mount.textContent, /PRIVATE|first|stale/);
    assert.equal(screen.textContent, "");
    assert.equal(f.screen(), undefined);
    assert.ok(f.calls[0].options.signal.aborted);
    assert.equal(f.find("button", detach).disabled, false);
  }
});

test("only focused trusted keyboard or IME input can send one bounded copied frame", async () => {
  const f = fixture();
  const screen = f.open();
  const entry = f.inputs[0];
  const bytes = Uint8Array.of(3, 10, 0x61);
  f.key(bytes, { trusted: false });
  f.key(bytes, { focused: false });
  f.key(bytes, { target: f.draft });
  f.key(bytes, { target: screen });
  f.key(bytes, { type: "drop" });
  f.key(bytes, { type: "beforeinput", inputType: "insertFromPaste" });
  f.key(bytes, { type: "beforeinput", inputType: "insertFromDrop" });
  f.key(bytes, { type: "beforeinput", inputType: "insertCompositionText" });
  f.key(bytes, { type: "beforeinput", inputType: "insertText", dataTransfer: {} });
  f.key(bytes, { key: "v", ctrlKey: true });
  f.key(bytes, { code: "KeyV", metaKey: true });
  f.key(bytes, { key: "Insert", shiftKey: true });
  f.key(bytes, { key: "Process", isComposing: true });
  entry.submit({ isTrusted: true }, bytes);
  assert.deepEqual(f.kinds(), ["requestAttach"]);
  const tooLarge = new Uint8Array(64 * 1024 + 1);
  Object.defineProperty(tooLarge, "byteLength", { value: 1 });
  for (const invalid of ["hello", new Uint8Array(), new Uint16Array(1), tooLarge]) {
    f.key(invalid);
    assert.match(f.notices()[1], /input was not sent/);
  }
  assert.deepEqual(f.kinds(), ["requestAttach"]);
  const event = f.key(bytes);
  bytes.fill(7);
  assert.deepEqual(f.calls[1].args, [Uint8Array.of(3, 10, 0x61)]);
  assert.notEqual(f.calls[1].args[0], bytes);
  f.key(bytes); // Waits for the delivery in flight instead of being lost.
  assert.equal(f.calls.length, 2);
  await f.respond(true);
  assert.deepEqual(f.calls[2].args, [Uint8Array.of(7, 7, 7)]);
  await f.respond(true);
  entry.submit(event, bytes);
  assert.equal(f.calls.length, 3);
  const max = new Uint8Array(64 * 1024).fill(0x61);
  f.key(max, { type: "compositionend" });
  assert.equal(f.calls.at(-1).args[0].byteLength, max.byteLength);
  await f.respond(false);
  assert.match(f.notices()[1], /Input delivery was not verified\. Do not replay/);
  assert.equal(screen.textContent, "");
  assert.ok(f.calls[0].options.signal.aborted);
  f.key(bytes);
  assert.equal(f.calls.length, 4);
  assert.equal(f.find("button", detach).disabled, false);
});

test("a resize keeps the previous frame and holds typed keys until the new one", async () => {
  const f = fixture();
  const display = f.open();
  const columns = f.controls("Columns");
  const rows = f.controls("Rows");
  assert.equal(columns.max, "400");
  assert.equal(rows.max, "160");
  f.click(resize, false);
  for (const [width, height] of [["0", "24"], ["401", "1"], ["12", "161"], ["1", "1.5"], ["", "80"]]) {
    columns.value = width;
    rows.value = height;
    f.click(resize);
    assert.match(f.notices()[1], /whole-number dimensions/);
  }
  assert.equal(f.calls.length, 1);
  columns.value = "400";
  rows.value = "160";
  f.click(resize);
  f.click(resize);
  f.key(Uint8Array.of(65));
  assert.deepEqual(f.kinds(), ["requestAttach", "resize"]);
  assert.deepEqual(f.calls[1].args, [400, 160]);
  assert.equal(f.calls[1].options.revision, 0);
  assert.equal(display.hidden, false);
  assert.equal(display.textContent, "first");
  f.output(2, 0, frame(80, 24, "in flight"));
  assert.equal(display.textContent, "first");
  await f.respond(1);
  assert.match(f.notices()[1], /Host accepted local resize; waiting for its projected viewport/);
  assert.equal(display.textContent, "first");
  f.click(resize);
  f.key(Uint8Array.of(65));
  assert.deepEqual(f.kinds(), ["requestAttach", "resize"]);
  f.output(3, 1, frame(400, 160, "after resize"));
  assert.equal(display.hidden, false);
  assert.equal(display.children.length, 160);
  assert.equal(display.children[0].style.gridTemplateColumns, "repeat(400, 1ch)");
  assert.equal(display.textContent, "after resize");
  assert.match(f.notices()[1], /Local resize and viewport confirmed at 400 columns and 160 rows; native size was not verified/);
  assert.deepEqual(f.kinds(), ["requestAttach", "resize", "send"]);
  assert.deepEqual(f.calls[2].args, [Uint8Array.of(65, 65)]);
  await f.respond(true);
  columns.value = "1";
  rows.value = "1";
  f.click(resize);
  assert.deepEqual(f.calls[3].args, [1, 1]);
  assert.equal(f.calls[3].options.revision, 1);
  await f.respond({ accepted: true });
  assert.match(f.notices()[1], /Local resize was not verified/);
  assert.equal(display.textContent, "");
  assert.ok(f.calls[0].options.signal.aborted);
});

test("the explicit window control leaves the sole dock usable if the browser blocks it", async () => {
  const f = fixture();
  const screen = f.open();
  const dock = f.inputs[0];
  f.click(popout, false);
  assert.equal(f.opens, 0);
  f.click(popout);
  assert.equal(f.opens, 1);
  assert.strictEqual(f.screen(), screen);
  assert.deepEqual(f.inputs, [dock]);
  assert.equal(dock.signal.aborted, false);
  assert.match(f.notices()[2], /browser blocked.*dock/i);
  assert.deepEqual(f.kinds(), ["requestAttach"]);
  f.key(Uint8Array.of(65));
  assert.deepEqual(f.kinds(), ["requestAttach", "send"]);
  await f.respond(true);
});

test("redock admits fresh input without letting a retired adapter or pending fit cross the handoff", async () => {
  const f = fixture();
  const screen = f.open();
  const originalDock = f.inputs[0];
  const popup = f.allowPopup();
  f.click(popout);
  const popupInput = f.inputs[1];
  const pendingFit = f.pump;
  const [toolbar, slot, ruler] = popup.document.body.children;
  let measurements = 0;
  slot.measure = () => {
    measurements++;
    return { width: 960, height: 400 };
  };
  ruler.measure = () => ({ width: 128, height: 20 });
  assert.strictEqual(screen.ownerDocument, popup.document);
  assert.ok(pendingFit);
  popup.dispatch("resize");
  assert.deepEqual(f.kinds(), ["requestAttach"]);

  toolbar.firstElementChild.click();
  assert.strictEqual(f.screen(), screen);
  assert.equal(popup.closed, true);
  pendingFit(); // A browser timer callback already scheduled before the return.
  assert.equal(measurements, 0);
  f.key(Uint8Array.of(65), { entry: originalDock, type: "compositionend" });
  f.key(Uint8Array.of(66), { entry: popupInput });
  assert.deepEqual(f.kinds(), ["requestAttach"]);
  for (const retired of [originalDock, popupInput]) {
    assert.equal(retired.disposed, 1);
    assert.equal(retired.signal.aborted, true);
    assert.equal(retired.control.isConnected, false);
  }
  assert.equal(f.inputs.length, 3);
  assert.equal(f.inputs[2].surface.hidden, false);
  f.key(Uint8Array.of(67), { entry: f.inputs[2] });
  assert.deepEqual(f.kinds(), ["requestAttach", "send"]);
  assert.deepEqual(f.calls[1].args, [Uint8Array.of(67)]);
  assert.equal(f.calls[0].options.signal.aborted, false);
  assert.equal(f.draft.value, "unsent draft");
  await f.respond(true);
});

test("a terminal back from its own window takes typing again, unless the user is elsewhere", () => {
  for (const [how, elsewhere] of [["return", false], ["close", false], ["return", true], ["close", true]]) {
    const f = fixture();
    f.open();
    const popup = f.allowPopup();
    f.document.activeElement = f.find("button", popout);
    f.click(popout);
    f.document.activeElement = elsewhere ? f.draft : null;
    if (how === "return") popup.document.body.firstElementChild.firstElementChild.click();
    else popup.dispatch("pagehide");
    assert.equal(f.inputs.length, 3);
    f.soon();
    assert.strictEqual(f.document.activeElement, elsewhere ? f.draft : f.inputs[2].control, `${how} ${elsewhere}`);
  }
});

test("single-lifetime mode keeps the same transport through pop-out and redock with no detach", async () => {
  const f = fixture({ singleLifetime: true });
  f.start();
  assert.ok(!f.mount.tree.some(node => node.localName === "button" && node.textContent === withdraw));
  f.report(status("local-client"));
  f.output(1, 0, frame());
  const screen = f.screen();
  assert.ok(!f.mount.tree.some(node => node.localName === "button" && node.textContent === detach));
  f.key(Uint8Array.of(65, 0x1d, 66));
  assert.match(f.notices()[1], /input was not sent: Ctrl-\]/);
  assert.deepEqual(f.kinds(), ["requestAttach"]);

  const popup = f.allowPopup();
  f.click(popout);
  assert.strictEqual(screen.ownerDocument, popup.document);
  f.key(Uint8Array.of(0x1d), { entry: f.inputs.at(-1) });
  assert.deepEqual(f.kinds(), ["requestAttach"]);
  f.key(Uint8Array.of(67), { entry: f.inputs.at(-1) });
  assert.deepEqual(f.calls[1].args, [Uint8Array.of(67)]);
  await f.respond(true);
  popup.document.body.firstElementChild.firstElementChild.click();
  assert.strictEqual(f.screen(), screen);
  assert.equal(popup.closed, true);

  f.click(resize);
  assert.deepEqual(f.kinds(), ["requestAttach", "send", "resize"]);
  await f.respond(1);
  f.output(2, 1, frame(80, 24, "same viewport"));
  assert.equal(screen.textContent, "same viewport");
  assert.equal(f.calls[0].options.signal.aborted, false);

  await f.reject(f.calls[0]);
  assert.match(f.notices()[0], /Local terminal cleanup was not verified/);
  assert.match(f.notices()[0], /No further terminal attachment is available/);
  assert.ok(f.calls[0].options.signal.aborted);
  f.view.show(null);
  f.view.show("terminals");
  f.click(request);
  assert.deepEqual(f.kinds(), ["requestAttach", "send", "resize"]);
});

test("popup loss during fit restores a usable dock without waiting for another frame", async () => {
  const f = fixture();
  const screen = f.open();
  const popup = f.allowPopup();
  f.click(popout);
  const [, slot, ruler] = popup.document.body.children;
  slot.measure = () => {
    popup.closed = true; // Close observed during geometry read, before pagehide.
    return { width: 960, height: 400 };
  };
  ruler.measure = () => ({ width: 128, height: 20 });
  f.pump();
  assert.strictEqual(f.screen(), screen);
  assert.equal(f.pump, null);
  assert.match(f.notices()[2], /old terminal surface is retired.*back in the dock/);
  assert.deepEqual(f.kinds(), ["requestAttach"]);
  const dock = f.inputs.at(-1);
  assert.equal(dock.surface.hidden, false);
  f.key(Uint8Array.of(65), { entry: dock });
  assert.deepEqual(f.kinds(), ["requestAttach", "send"]);
  await f.respond(true);
});

test("resize refuses premature, replayed, wrong-geometry and old-generation frames even for same size", async () => {
  for (const [acknowledged, args] of [
    [false, [2, 1, frame()]], [true, [2, 0, frame()]], [true, [1, 1, frame()]],
    [true, [2, 1, frame(81)]], [true, [2, 2, frame()]],
  ]) {
    const f = fixture();
    const screen = f.open();
    f.click(resize);
    assert.deepEqual(f.calls[1].args, [80, 24]);
    if (acknowledged) await f.respond(1);
    f.output(...args);
    if (!acknowledged) await f.respond(1);
    assert.equal(screen.textContent, "");
    assert.match(f.notices()[0], /Local retirement was not verified/);
    assert.ok(f.calls[0].options.signal.aborted);
  }
  const f = fixture();
  const screen = f.open();
  f.click(resize);
  await f.respond(1);
  f.output(2, 1, frame(80, 24, "fresh same size"));
  assert.equal(screen.textContent, "fresh same size");
  assert.match(f.notices()[1], /viewport confirmed/);
});

test("docked grip previews trusted drag locally and sends one bounded resize at matching release", async () => {
  const f = fixture();
  const screen = f.open();
  const grip = f.grip();
  assert.equal(grip.localName, "button");
  assert.equal(grip.type, "button");
  assert.match(grip.attributes.get("aria-keyshortcuts"), /ArrowLeft ArrowRight ArrowUp ArrowDown/);
  assert.match(grip.attributes.get("aria-description"), /arrow keys/);
  assert.equal(grip.style.touchAction, "none");
  assert.equal(grip.attributes.get("aria-disabled"), "false");
  assert.equal(f.preview().attributes.get("aria-hidden"), "true");
  assert.equal(f.find("details").open, false);
  assert.equal(f.find("summary").textContent, "Set exact size");
  f.pointer("pointerdown", { trusted: false });
  f.pointer("pointerdown", { isPrimary: false });
  f.pointer("pointerdown", { button: 2 });
  assert.equal(grip.hasPointerCapture(7), false);
  f.pointer("pointerup", { clientX: 140 });
  assert.deepEqual(f.kinds(), ["requestAttach"]);
  f.pointer("pointerdown");
  f.pointer("pointerup", { clientX: 101, clientY: 101 }); // Click, not a cell change.
  assert.deepEqual(f.kinds(), ["requestAttach"]);

  assert.equal(f.pointer("pointerdown").defaultPrevented, true);
  assert.equal(f.document.activeElement, grip);
  assert.equal(grip.hasPointerCapture(7), true);
  f.pointer("pointermove", { clientX: 124, clientY: 117 });
  assert.equal(f.preview().textContent, "83 × 25");
  assert.equal(f.preview().hidden, false);
  f.pointer("pointermove", { trusted: false, clientX: 1_000_000 });
  f.pointer("pointerup", { pointerId: 8, clientX: 4_000 });
  f.pointer("pointerup", { trusted: false, clientX: 4_000 });
  assert.equal(f.preview().textContent, "83 × 25");
  f.output(2, 0, frame(80, 24, "during drag"));
  assert.equal(screen.textContent, "during drag");
  assert.deepEqual(f.kinds(), ["requestAttach"]);

  f.pointer("pointerup", { clientX: 100_000, clientY: -10_000 });
  f.pointer("pointerup", { clientX: 124, clientY: 117 });
  grip.dispatch("click", true, { detail: 1 });
  assert.equal(f.find("details").open, false);
  assert.equal(grip.hasPointerCapture(7), false);
  assert.equal(f.preview().hidden, true);
  assert.equal(f.preview().textContent, "");
  assert.deepEqual(f.kinds(), ["requestAttach", "resize"]);
  assert.deepEqual(f.calls[1].args, [400, 1]);
  assert.equal(grip.attributes.get("aria-disabled"), "true");
  assert.equal(screen.hidden, false);
  await f.respond(1);
  assert.equal(grip.attributes.get("aria-disabled"), "true");
  f.pointer("pointerdown");
  f.output(3, 1, frame(400, 1));
  f.pointer("pointerup", { clientY: 134 }); // An intent begun before the new viewport stays stale.
  assert.equal(grip.attributes.get("aria-disabled"), "false");
  assert.equal(f.controls("Columns").value, "400");
  assert.equal(f.controls("Rows").value, "1");
  assert.equal(f.document.activeElement, grip);
  grip.dispatch("keydown", true, { key: "ArrowRight" });
  grip.dispatch("keydown", true, { key: "ArrowUp" });
  assert.deepEqual(f.kinds(), ["requestAttach", "resize"]);
});

test("docked grip accepts focused trusted arrow intents, not repeats or pending retries", async () => {
  const f = fixture();
  f.open();
  const grip = f.grip();
  grip.dispatch("keydown", true, { key: "ArrowLeft" });
  grip.focus();
  for (const fields of [{ repeat: true }, { ctrlKey: true }, { metaKey: true }, { altKey: true }, { isComposing: true },
    { target: f.draft }, { currentTarget: f.draft }]) {
    grip.dispatch("keydown", true, { key: "ArrowLeft", ...fields });
  }
  grip.dispatch("keydown", false, { key: "ArrowLeft" });
  grip.dispatch("click", false, { detail: 0 });
  assert.equal(f.find("details").open, false);
  assert.deepEqual(f.kinds(), ["requestAttach"]);

  const intents = [
    ["ArrowLeft", false, 79, 24], ["ArrowDown", true, 79, 28],
    ["ArrowRight", true, 83, 28], ["ArrowUp", false, 83, 27],
  ];
  for (const [index, [key, shiftKey, columns, rows]] of intents.entries()) {
    assert.equal(grip.dispatch("keydown", true, { key, shiftKey }).defaultPrevented, true);
    const call = f.calls.at(-1);
    assert.deepEqual(call.args, [columns, rows]);
    assert.deepEqual(f.kinds(), ["requestAttach", ...Array(index + 1).fill("resize")]);
    grip.dispatch("keydown", true, { key });
    await f.respond(index + 1, call);
    grip.dispatch("keydown", true, { key });
    f.output(index + 2, index + 1, frame(columns, rows));
    assert.equal(f.calls.at(-1), call);
  }
  grip.dispatch("click", true, { detail: 0 });
  assert.equal(f.find("details").open, true);
  assert.equal(f.document.activeElement, f.controls("Columns"));
  assert.equal(f.calls.length, 5);
});

test("docked grip has no authority before projected local client or during input backpressure", async () => {
  const f = fixture();
  f.view.show("terminals");
  const grip = f.grip();
  const blocked = () => {
    assert.equal(grip.attributes.get("aria-disabled"), "true");
    f.pointer("pointerdown");
    f.pointer("pointerup", { clientX: 140 });
    grip.focus();
    grip.dispatch("keydown", true, { key: "ArrowDown" });
    assert.equal(grip.hasPointerCapture(7), false);
    assert.ok(!f.kinds().includes("resize"));
  };
  blocked(); // No approval requested.
  f.click(request);
  blocked();
  f.report(status("opening"));
  blocked();
  f.report(status("local-client"));
  blocked();
  f.output(1, 0, frame());
  f.key(Uint8Array.of(65));
  blocked();
  await f.respond(true);
  f.output(2, 0, frame());
  assert.deepEqual(f.kinds(), ["requestAttach", "send"]);
});

test("canceled or out-of-scope drags never send at a late release", async () => {
  for (const [kind, loseScope] of Object.entries({
    "pointer cancel": f => f.pointer("pointercancel"),
    "lost capture": f => f.pointer("lostpointercapture"),
    "lost capture without notification": f => f.grip().releasePointerCapture(7),
    escape: f => f.grip().dispatch("keydown", true, { key: "Escape" }),
    "grip blur": f => f.draft.focus(),
    "window blur": f => f.document.defaultView.dispatchEvent(new Event("blur")),
    pagehide: f => f.document.defaultView.dispatchEvent(new Event("pagehide")),
    "leave and return": f => { f.view.show(null); f.view.show("terminals"); },
    "scope destroyed": f => f.view.destroy(),
    "mount removed": f => f.mount.remove(),
    "panel removed": f => f.mount.firstElementChild.remove(),
    "dock removed": f => f.grip().parentNode.remove(),
    detach: f => f.click(detach),
    revoked: f => f.respond(retirement("authorization-lost")),
    "transport lost": f => f.reject(f.calls[0]),
    "geometry fenced": f => f.output(2, 0, frame(81)),
    "input sent while dragging": async f => {
      f.key(Uint8Array.of(65));
      await f.respond(true);
    },
  })) {
    const f = fixture();
    f.open();
    const grip = f.grip(), preview = f.preview();
    f.pointer("pointerdown");
    f.pointer("pointermove", { clientX: 140 });
    assert.equal(preview.hidden, false);
    await loseScope(f);
    f.pointer("pointerup", { control: grip, clientX: 140 });
    assert.equal(grip.hasPointerCapture(7), false, kind);
    assert.equal(preview.hidden, true, kind);
    assert.ok(!f.kinds().includes("resize"), kind);
  }
});

test("explicit detach drops rendering and input immediately and uses the host's local cleanup result", async () => {
  for (const cleanup of [true, false]) {
    const f = fixture();
    const screen = f.open();
    f.key(Uint8Array.of(65));
    f.click(detach, false);
    assert.deepEqual(f.kinds(), ["requestAttach", "send"]);
    f.click(detach);
    f.click(detach);
    assert.deepEqual(f.kinds(), ["requestAttach", "send", "detach"]);
    assert.deepEqual(f.calls[2].args, []);
    assert.ok(f.calls[1].options.signal.aborted);
    assert.equal(f.inputs[0].disposed, 1);
    assert.equal(f.calls[0].options.signal.aborted, false);
    f.output(2, 0, frame(80, 24, "late"));
    await f.respond(true, f.calls[1]);
    await f.respond(retirement("detached", true), f.calls[0]);
    assert.match(f.notices()[0], /Requesting local retirement/);
    await f.respond(retirement("detached", cleanup));
    assert.match(f.notices()[0], cleanup ? /confirmed local client cleanup only/ : /Local retirement was not verified/);
    assert.match(f.notices()[0], cleanup ? /Native controller release was not verified/ : /Check on the host/);
    assert.ok(f.calls[0].options.signal.aborted);
    assert.equal(screen.textContent, "");
    assert.equal(f.inputs[0].disposed, 1);
    f.click(request);
    assert.equal(f.calls.length, 3);
  }
});

test("withdrawal before local spawn and lost/invalid detach results never invent cleanup", async () => {
  const pending = fixture();
  pending.start();
  pending.click(withdraw);
  assert.deepEqual(pending.kinds(), ["requestAttach", "detach"]);
  pending.report(status("local-client"));
  await pending.respond(retirement("authorization-lost"));
  assert.deepEqual(pending.inputs, []);
  assert.match(pending.notices()[0], /authorization is no longer valid.*local client cleanup only/);
  for (const raw of [null, true, retirement("PRIVATE /host/path"), retirement("detached", 1), status("local-client")]) {
    const f = fixture();
    f.open();
    f.click(detach);
    await f.respond(raw);
    assert.match(f.notices()[0], /Local retirement was not verified/);
    assert.doesNotMatch(f.mount.textContent, /PRIVATE|\/host\/path|confirmed local client cleanup/);
  }
  const lost = fixture();
  lost.open();
  lost.click(detach);
  await lost.reject();
  assert.match(lost.notices()[0], /Local retirement was not verified/);
});

test("view exit and revocation abort stale attach, resize and detach without reconnect or success claims", async () => {
  for (const phase of ["opening", "resize", "resize acknowledged", "detaching"]) {
    for (const revoke of [false, true]) {
      const f = fixture();
        const screen = phase === "opening" ? (f.start(), undefined) : f.open();
        if (phase.startsWith("resize")) f.click(resize);
        if (phase === "resize acknowledged") await f.respond(1);
      if (phase === "detaching") f.click(detach);
      const stale = f.find("button", request);
      const count = f.calls.length;
      if (revoke) f.view.destroy();
      else f.view.show(null);
      assert.deepEqual(f.mount.children, []);
        const stillPending = phase === "resize acknowledged" ? f.calls.slice(0, 1) : f.calls;
        assert.ok(stillPending.every(call => call.options.signal.aborted));
      f.report(status("local-client"));
        f.output(2, phase.startsWith("resize") ? 1 : 0, frame(80, 24, "late"));
      await f.respond(retirement(), f.calls[0]);
        if (phase === "resize" || phase === "detaching") await f.respond(phase === "resize" ? 1 : retirement());
      f.view.show("terminals");
      stale.click();
      assert.equal(f.calls.length, count);
      if (revoke) assert.deepEqual(f.mount.children, []);
      else {
        assert.match(f.notices()[0], /Local retirement was not verified/);
        assert.ok(f.find("button", request).disabled);
      }
        assert.ok(f.inputs.every(entry => entry.disposed === 1));
        assert.equal(screen?.textContent ?? "", "");
    }
  }
});

test("input adapter failure fences the attempt without exposing diagnostics; explicit cleanup stays separate", async () => {
  const f = fixture({ failMount: true });
  f.open(false);
  assert.ok(f.calls[0].options.signal.aborted);
  assert.equal(f.screen(), undefined);
  assert.match(f.notices()[0], /transport or display became unavailable.*Local retirement was not verified/);
  assert.doesNotMatch(f.mount.textContent, /PRIVATE|\/host\/path/);
  await f.reject(f.calls[0]);
  f.click(detach);
  assert.deepEqual(f.kinds(), ["requestAttach", "detach"]);
  assert.equal(f.calls[1].options.signal.aborted, false);
  await f.respond(retirement("authorization-lost"));
  assert.match(f.notices()[0], /confirmed local client cleanup only/);
});

test("aborting observation on malformed output is not cleanup; the original retired receipt still counts", async () => {
  const f = fixture({ failDispose: true });
  const screen = f.open();
  f.output(2, 0, []);
  assert.equal(screen.textContent, "");
  assert.match(f.notices()[0], /Local retirement was not verified/);
  assert.doesNotMatch(f.mount.textContent, /PRIVATE|\/host\/path/);
  await f.respond(retirement("authorization-lost"));
  assert.match(f.notices()[0], /no longer valid.*confirmed local client cleanup only/);
  assert.equal(f.inputs[0].disposed, 1);
});

test("an idle close says why and offers to reopen, except for a single attachment", async () => {
  const f = fixture({ reattach: true });
  f.open();
  await f.respond(retirement("idle"));
  assert.match(f.notices()[0], /without typing or pasting\..*Request a terminal attachment to reopen it\.$/);
  assert.equal(f.find("button", request).disabled, false);

  const single = fixture({ singleLifetime: true });
  single.open();
  await single.respond(retirement("idle"));
  assert.match(single.notices()[0], /without typing or pasting\..*No further terminal attachment is available/);
  assert.doesNotMatch(single.notices()[0], /reopen/);
  assert.equal(single.find("button", request).disabled, true);
});

test("a failed paste says that part of it may have arrived", async () => {
  const f = fixture();
  f.open();
  f.key(Uint8Array.of(97), { type: "paste" });
  assert.deepEqual(f.kinds(), ["requestAttach", "paste"]);
  await f.respond(false);
  await new Promise(setImmediate);
  assert.match(f.notices()[1], /Part of the paste may have reached the shell\..*press Ctrl\+C first/);
});

test("after a grip drag the terminal has the keyboard again", async () => {
  const f = fixture({ reattach: true });
  f.open();
  assert.match(f.notices()[0], /spawned a local terminal client/);
  f.pointer("pointerdown");
  assert.equal(f.document.activeElement, f.grip());
  f.pointer("pointerup", { clientX: 140 });
  assert.equal(f.document.activeElement, f.inputs[0].control);
});

test("transport loss clears a live display and aborts in-flight input without replay or cleanup claims", async () => {
  const f = fixture();
  const screen = f.open();
  f.key(Uint8Array.of(65));
  await f.reject(f.calls[0]);
  assert.equal(screen.textContent, "");
  assert.ok(f.calls[1].options.signal.aborted);
  f.output(2, 0, frame(80, 24, "late"));
  await f.respond(true, f.calls[1]);
  assert.match(f.notices()[0], /Local retirement was not verified/);
  assert.doesNotMatch(f.mount.textContent, /late|PRIVATE|confirmed local client cleanup/);
  f.click(detach);
  assert.deepEqual(f.kinds(), ["requestAttach", "send", "detach"]);
  await f.respond(retirement("authorization-lost"));
  assert.match(f.notices()[0], /confirmed local client cleanup only/);
});

test("a frame interrupted by removal cannot paint or invoke input", () => {
  const f = fixture();
  const screen = f.open();
  const data = frame();
  const cells = new Proxy(data.cells, {
    getOwnPropertyDescriptor(target, key) {
      if (key === "0") {
        f.key(Uint8Array.of(65));
        f.view.show(null);
      }
      return Object.getOwnPropertyDescriptor(target, key);
    },
  });
  f.output(2, 0, { ...data, cells });
  assert.equal(screen.textContent, "");
  assert.deepEqual(f.mount.children, []);
  assert.deepEqual(f.kinds(), ["requestAttach"]);
  assert.ok(f.calls[0].options.signal.aborted);
});

function inputFixture() {
  const sent = [], listeners = new Map();
  const control = {
    value: "", setAttribute() {}, remove() {},
    addEventListener(type, fn) { listeners.set(type, fn); },
  };
  const surface = { append() {}, ownerDocument: { createElement: () => control, defaultView: { navigator: {} } } };
  mountTerminalInput(surface, {
    signal: new AbortController().signal,
    input: (_, bytes) => sent.push(new TextDecoder().decode(bytes)),
  });
  const emit = (type, fields) => {
    const event = { type, isTrusted: true, dataTransfer: null, ...fields, preventDefault() { event.prevented = true; } };
    listeners.get(type)(event);
    return event;
  };
  return { sent, control, emit };
}

test("a dead key or input method composes undisturbed and sends its result once", () => {
  const f = inputFixture();
  f.emit("keydown", { key: "Dead", code: "Backslash" });
  const preview = f.emit("beforeinput", { inputType: "insertCompositionText", data: "~", isComposing: true });
  f.control.value = "~";
  f.emit("input", { isComposing: true });
  assert.equal(preview.prevented, undefined);
  assert.equal(f.control.value, "~");
  f.emit("keydown", { key: "a", code: "KeyA", isComposing: true });
  f.emit("beforeinput", { inputType: "insertCompositionText", data: "\u00e3", isComposing: true });
  assert.deepEqual(f.sent, []);
  f.emit("compositionend", { data: "forged", isTrusted: false });
  assert.deepEqual(f.sent, []);
  f.emit("beforeinput", { inputType: "insertCompositionText", data: "\u00e3", isComposing: true });
  f.emit("compositionend", { data: "\u00e3", isTrusted: false }); // As Chromium sends it.
  f.emit("compositionend", { data: "\u00e3", isTrusted: false }); // Not a second time.
  f.emit("compositionend", { data: "" });
  assert.deepEqual(f.sent, ["\u00e3"]);
  assert.equal(f.control.value, "");
  assert.equal(f.emit("beforeinput", { inputType: "insertText", data: "@" }).prevented, true);
  assert.deepEqual(f.sent, ["\u00e3", "@"]);
});

test("modifier keys use the terminal encodings and browser shortcuts stay with the browser", () => {
  const press = (key, modifiers = "", more = {}) => terminalKey({
    key, code: more.code ?? (key.length === 1 ? `Key${key.toUpperCase()}` : key),
    ctrlKey: modifiers.includes("C"), shiftKey: modifiers.includes("S"), altKey: modifiers.includes("A"),
    metaKey: modifiers.includes("M"), ...more,
  }, more.mac);
  for (const [key, modifiers, expected] of [
    ["b", "A", "\x1bb"], [".", "A", "\x1b."], ["B", "AS", "\x1bB"], ["Backspace", "A", "\x1b\x7f"],
    ["Backspace", "C", "\b"], ["Enter", "", "\r"], ["Enter", "S", "\r"], ["Enter", "A", "\x1b\r"],
    ["ArrowLeft", "", "\x1b[D"], ["ArrowLeft", "C", "\x1b[1;5D"], ["ArrowLeft", "A", "\x1b[1;3D"],
    ["ArrowUp", "S", "\x1b[1;2A"], ["ArrowLeft", "CS", "\x1b[1;6D"], ["Home", "S", "\x1b[1;2H"],
    ["Delete", "C", "\x1b[3;5~"], ["F1", "", "\x1bOP"], ["F5", "S", "\x1b[15;2~"], ["Tab", "S", "\x1b[Z"],
    ["a", "C", "\x01"], ["c", "C", "\x03"], [" ", "C", "\x00"], ["\\", "C", "\x1c"], ["[", "C", "\x1b"],
    ["/", "C", "\x1f"], ["_", "CS", "\x1f"],
  ]) assert.equal(press(key, modifiers), expected, `${modifiers} ${key}`);
  assert.equal(press("\u0441", "C", { code: "KeyC" }), "\x03");
  for (const [key, modifiers, more] of [
    ["a", ""], ["v", "C"], ["V", "CS"], ["C", "CS"], ["Insert", "S"], ["Insert", "C"], ["PageUp", "C"],
    ["-", "C"], ["c", "M"], ["Dead", ""], ["\u20ac", "CA"], ["b", "A", { mac: true }],
    ["@", "", { getModifierState: () => true }],
  ]) assert.equal(press(key, modifiers, more), undefined, `${modifiers} ${key}`);
});

test("only the user's paste gesture hands clipboard text to the terminal", () => {
  const f = inputFixture();
  const clipboardData = { getData: type => type === "text/plain" ? "one\r\ntwo\u001b[201~" : "" };
  assert.equal(f.emit("paste", { clipboardData }).prevented, true);
  assert.deepEqual(f.sent, ["one\r\ntwo\u001b[201~"]); // The host does the sanitizing.
  f.emit("paste", { clipboardData, isTrusted: false });
  f.emit("paste", { clipboardData: { getData: () => "" } });
  assert.equal(f.emit("drop", {}).prevented, true);
  assert.equal(f.sent.length, 1);
  f.emit("paste", { clipboardData: { getData: () => "x".repeat(200_000) } });
  assert.equal(f.sent[1].length, 64 * 1024 + 1); // Over the limit, so it is refused aloud.
});

test("a paste is its own bounded command and is acknowledged like input", async t => {
  const f = wireFixture();
  t.after(f.abort);
  const active = f.transport.requestAttach(f.options);
  const closed = assert.rejects(active);
  const socket = await f.opened;
  socket.emit("open");
  socket.emit("message", f.record(1));
  const signal = f.options.signal;
  assert.equal(f.transport.paste(new Uint8Array(64 * 1024 + 1), { signal }), false);
  const paste = f.transport.paste(Uint8Array.of(97, 0x1d), { signal });
  assert.equal(socket.writes[0].toString("hex"), "4f4d540104000000000000000100000000000000000000000261" + "1d");
  socket.emit("message", f.record(3, [1, 0]));
  assert.equal(await paste, true);
  f.abort();
  await closed;
});

test("copy happens only on the user's own gesture and only with a selection", () => {
  let commands = 0, selected = "picked text";
  const listeners = new Map(), sent = [];
  const control = { value: "", setAttribute() {}, remove() {}, addEventListener(type, fn) { listeners.set(type, fn); } };
  const owner = { createElement: () => control, defaultView: { navigator: {} }, execCommand: () => { commands++; } };
  control.ownerDocument = owner;
  mountTerminalInput({ append() {}, ownerDocument: owner }, {
    signal: new AbortController().signal, input: (_, bytes) => sent.push(...bytes), copy: () => selected,
  });
  const emit = (type, fields) => {
    const data = [];
    const event = {
      type, isTrusted: true, clipboardData: { setData: (...args) => data.push(args) },
      preventDefault() { event.prevented = true; }, ...fields,
    };
    listeners.get(type)(event);
    return { event, data };
  };
  assert.equal(emit("keydown", { key: "C", code: "KeyC", ctrlKey: true, shiftKey: true }).event.prevented, true);
  assert.equal(commands, 1);
  assert.deepEqual(sent, []);
  assert.deepEqual(emit("copy").data, [["text/plain", "picked text"]]);
  assert.deepEqual(emit("copy", { isTrusted: false }).data, []);
  selected = "";
  const nothing = emit("copy");
  assert.deepEqual(nothing.data, []);
  assert.equal(nothing.event.prevented, undefined);
  emit("keydown", { key: "c", code: "KeyC", ctrlKey: true, shiftKey: false });
  assert.deepEqual(sent, [3]); // Control+C stays the interrupt.
});

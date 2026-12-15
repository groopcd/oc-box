import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import { setImmediate } from "node:timers/promises";
import { compileFunction } from "node:vm";
import { createStudioComposerView } from "../src/oc_box/web_studio_composer.mjs";
import { createStudioTranscriptView } from "../src/oc_box/web_studio_transcript.mjs";

class Element {
  constructor(document, tag) {
    this.ownerDocument = document;
    this.localName = tag;
    this.nodes = [];
    this.attrs = new Map();
    this.listeners = new Map();
    this.id = this.className = this.copy = this.value = "";
    this.parentNode = null;
  }
  hasChildNodes() { return this.nodes.length > 0 || !!this.copy; }
  append(...nodes) {
    for (const node of nodes) {
      if (node instanceof Element) {
        node.remove();
        node.parentNode = this;
      }
      this.nodes.push(node);
    }
  }
  remove() {
    if (!this.parentNode) return;
    this.parentNode.nodes.splice(this.parentNode.nodes.indexOf(this), 1);
    this.parentNode = null;
  }
  replaceChildren(...nodes) {
    for (const child of this.children) child.parentNode = null;
    this.nodes = [];
    this.copy = "";
    this.append(...nodes);
  }
  get children() { return this.nodes.filter(node => node instanceof Element); }
  get isConnected() { return this === this.ownerDocument.body || !!this.parentNode?.isConnected; }
  contains(node) { return this.tree.includes(node); }
  closest(tag) { return this.localName === tag ? this : this.parentNode?.closest(tag) ?? null; }
  setAttribute(name, value) { this.attrs.set(name, value); }
  set textContent(value) { this.replaceChildren(); this.copy = value; }
  get textContent() { return this.copy + this.nodes.map(node => node.textContent ?? node).join(""); }
  set innerHTML(_) { assert.fail("Studio content must not parse HTML"); }
  get tree() { return [this, ...this.children.flatMap(child => child.tree)]; }
  addEventListener(type, fn) {
    assert(!this.listeners.has(type), "fixture supports one listener per event");
    this.listeners.set(type, fn);
  }
  removeEventListener(type, fn) {
    if (this.listeners.get(type) === fn) this.listeners.delete(type);
  }
  // Model delivery even on a disabled control to check the JS guards too.
  fire(type, isTrusted, fields) {
    return this.listeners.get(type)?.({ type, isTrusted, currentTarget: this, ...fields });
  }
}

function fixture(transport = async () => "queued", options) {
  const document = { createElement: tag => new Element(document, tag) };
  document.createElementNS = (_, tag) => document.createElement(tag);
  document.body = document.createElement("body");
  const center = document.createElement("main");
  const frame = document.createElement("iframe");
  const transcriptMount = document.createElement("div");
  const mount = document.createElement("div");
  frame.setAttribute("src", "/opaque/native/frame");
  center.id = "workspace-studio-center";
  transcriptMount.id = "workspace-studio-transcript";
  mount.id = "workspace-studio-composer";
  center.append(transcriptMount, mount);
  document.body.append(center, frame);
  const initial = { sessionID: "ses_example", generation: 1 };
  let selected = initial;
  const readSelection = () => typeof selected === "function" ? selected() : selected;
  const transcript = createStudioTranscriptView(transcriptMount, readSelection);
  const actions = [];
  const view = createStudioComposerView(mount, readSelection, action => {
    actions.push(action);
    return transport(action);
  }, options);
  const editor = () => mount.tree.find(node => node.localName === "textarea");
  const send = mount.tree.find(node => node.localName === "button");
  const status = mount.tree.find(node => node.attrs.get("role") === "status");
  return {
    document, center, transcriptMount, transcript, mount, frame, view, send, status, actions,
    get editor() { return editor(); },
    select(value) { selected = value; },
    type(value, trusted = true) {
      const field = editor();
      field.value = value;
      field.fire("input", trusted);
    },
    click(trusted = true) { return send.fire("click", trusted); },
  };
}

function deferred() {
  let settle;
  const promise = new Promise(resolve => { settle = resolve; });
  return { promise, settle };
}

test("approved composer classes and only real controls, stable alongside the transcript", async () => {
  const f = fixture();
  assert(f.mount.hidden);
  f.view.refresh();
  assert(!f.mount.hidden);
  assert.deepEqual(f.mount.children.map(node => node.className),
    ["compose", "composition-note", "composition-note composition-status"]);
  const [compose, note] = f.mount.children;
  assert.deepEqual(compose.children.map(node => node.localName), ["textarea", "div"]);
  assert.equal(compose.children[1].className, "compose-foot");
  assert.equal(f.editor.placeholder, "Ask about the workspace…");
  assert.equal(f.editor.attrs.get("aria-describedby"), note.id);
  assert.equal(f.editor.attrs.get("autocomplete"), "off");
  assert.equal(f.editor.spellcheck, false);
  assert.equal(f.send.type, "button");
  assert.equal(f.send.className, "send");
  assert.equal(f.send.textContent.trim(), "Send");
  assert.equal(f.send.children[0].attrs.get("aria-hidden"), "true");
  assert.equal(f.send.children[0].children[0].attrs.get("d"), "M12 20V4m-6 6 6-6 6 6");
  assert(f.mount.tree.every(node => !["form", "a", "input", "select", "iframe"].includes(node.localName) &&
    !node.attrs.has("name") && !node.attrs.has("form")));
  const text = "  First line\n\tSecond line <img src=ignored>  ";
  f.type(text);
  const projection = {
    sessionID: "ses_example", title: "Native conversation", messages: [], hasEarlier: false,
  };
  assert(f.transcript.commit(f.transcript.begin(), projection));
  assert(f.transcript.begin()); // The read view can clear while its sibling keeps the draft.
  assert(f.transcript.commit(f.transcript.begin(), projection));
  f.view.refresh();
  assert.deepEqual(f.center.children, [f.transcriptMount, f.mount]);
  assert.equal(f.transcriptMount.textContent.includes(text), false);
  assert.equal(f.editor.value, text);
  assert.deepEqual(f.actions, []);
  await f.click();
  assert.equal(f.frame.attrs.get("src"), "/opaque/native/frame");
  assert.deepEqual(f.actions, [{ sessionID: "ses_example", generation: 1, text }]);
  assert(Object.isFrozen(f.actions[0]));
  assert.equal(f.editor.value, "");
  assert(f.send.disabled);
  assert.match(f.status.textContent, /acknowledged.*Execution is not confirmed/);
  await f.click();
  assert.equal(f.actions.length, 1);
});

test("input, Enter in the draft, synthetic clicks and stale/programmatic text cannot Send", async () => {
  const f = fixture();
  f.view.refresh();
  assert(f.send.disabled);
  f.type("a draft", false);
  await f.click();
  f.type("real draft");
  assert(!f.send.disabled);
  f.editor.fire("keydown", true);
  f.editor.fire("submit", true);
  await f.click(false);
  f.type("changed outside trusted input", false);
  await f.click();
  f.type("composing a draft");
  f.editor.fire("compositionstart", true);
  await f.click();
  f.editor.fire("compositionend", false);
  await f.click();
  assert.deepEqual(f.actions, []);
  f.editor.fire("compositionend", true);
  await f.click();
  assert.equal(f.actions[0].text, "composing a draft");

  f.type("do not reroute");
  f.select({ sessionID: "ses_other", generation: 2 });
  await f.click(); // Even if notification of the change has not reached refresh().
  assert.equal(f.actions.length, 1);
  assert(f.mount.hidden && f.send.disabled);
  assert.equal(f.editor.value, "");
  f.view.refresh();
  assert(!f.mount.hidden && f.send.disabled);
  assert.equal(f.editor.value, "");
});

test("UTF-8 bound, blank and control refusals never truncate and transmit a prefix", async () => {
  const f = fixture();
  f.view.refresh();
  for (const text of ["", " \t\n ", "\u0000", "valid\u0085no", "surrogate\ud800", "A".repeat(4097), "🦉".repeat(1025)]) {
    f.type(text);
    assert(f.send.disabled);
    await f.click();
  }
  assert.deepEqual(f.actions, []);
  assert.match(f.status.textContent, /4 KiB/);
  f.type("a draft before pasting");
  f.type("A".repeat(4097));
  assert.equal(f.editor.value, "a draft before pasting");
  assert(f.send.disabled);
  await f.click();
  assert.deepEqual(f.actions, []);
  const boundary = "🦉".repeat(1024);
  f.type(boundary);
  await f.click();
  assert.equal(f.actions[0].text, boundary);
});

test("a delayed input or composition event from a replaced field cannot become a new draft", async () => {
  const f = fixture();
  f.view.refresh();
  const former = f.editor;
  former.fire("compositionstart", true);
  f.type("old draft");
  f.select({ sessionID: "ses_other", generation: 2 });
  f.view.refresh();
  assert.notEqual(f.editor, former);
  assert.equal(former.value, "");
  former.value = "late edit from the departed selection";
  former.fire("input", true);
  former.fire("compositionend", true);
  assert.equal(f.editor.value, "");
  assert(f.send.disabled);
  await f.click();
  assert.deepEqual(f.actions, []);
  f.type("new draft");
  await f.click();
  assert.deepEqual(f.actions, [{ sessionID: "ses_other", generation: 2, text: "new draft" }]);
});

test("one action remains in flight, and an acknowledgment never erases a newer revision", async () => {
  const reply = deferred();
  const f = fixture(() => reply.promise);
  f.view.refresh();
  f.type("first draft");
  const work = f.click();
  assert(f.send.disabled);
  assert.match(f.status.textContent, /Sending to native OpenCode/);
  await f.click();
  f.type("editing while awaiting a result");
  await f.click();
  f.type("first draft"); // A real edit away and back is still a new revision.
  reply.settle("queued");
  await work;
  assert.equal(f.actions.length, 1);
  assert.equal(f.editor.value, "first draft");
  assert(!f.send.disabled);
  assert.match(f.status.textContent, /acknowledged/);
});

test("clear and away/back leave late receipts unable to affect a new draft", async () => {
  const reply = deferred();
  const f = fixture(() => reply.promise);
  f.view.refresh();
  f.type("old generation");
  const work = f.click();
  f.view.clear();
  assert(f.mount.hidden);
  assert.equal(f.editor.value, "");
  f.select({ sessionID: "ses_elsewhere", generation: 2 });
  f.view.refresh();
  f.type("other conversation");
  f.select({ sessionID: "ses_example", generation: 3 });
  f.view.refresh();
  assert.equal(f.editor.value, "");
  f.type("new generation");
  assert(f.send.disabled);
  await f.click();
  reply.settle("queued");
  await work;
  assert.deepEqual(f.actions, [{ sessionID: "ses_example", generation: 1, text: "old generation" }]);
  assert.equal(f.editor.value, "new generation");
  assert.equal(f.status.textContent, "");
  assert(!f.send.disabled);
});

test("a late result rechecks the live generation even without a shell notification", async () => {
  const reply = deferred();
  const f = fixture(() => reply.promise);
  const snapshot = { sessionID: "ses_example", generation: 1 };
  f.select(snapshot);
  f.view.refresh();
  f.type("bound to the old generation");
  const work = f.click();
  snapshot.generation = 2;
  reply.settle("unconfirmed");
  await work;
  assert.equal(f.actions[0].generation, 1);
  assert(f.mount.hidden && f.send.disabled);
  assert.equal(f.editor.value, "");
  assert.equal(f.status.textContent, "");
});

test("only verified refusal permits another attempt on the current draft; ambiguity is sticky", async () => {
  const refused = fixture(async () => "refused");
  refused.view.refresh();
  refused.type("try once");
  await refused.click();
  assert.match(refused.status.textContent, /Not sent/);
  assert.equal(refused.editor.value, "try once");
  assert(!refused.send.disabled);
  assert.equal(refused.actions.length, 1);

  const unexpected = [
    () => "unconfirmed",
    () => ({ status: "queued", secret: "do not show transport internals" }),
    () => { throw new Error("do not show transport internals"); },
    async () => { throw new Error("do not show transport internals"); },
    () => undefined,
  ];
  for (const transport of unexpected) {
    const f = fixture(transport);
    f.view.refresh();
    f.type("possibly queued");
    await f.click();
    assert.match(f.status.textContent, /unconfirmed.*already be queued.*native OpenCode/);
    assert(!f.mount.textContent.includes("do not show transport internals"));
    assert.equal(f.editor.value, "possibly queued");
    f.view.refresh();
    await f.click();
    f.type("edited draft");
    await f.click();
    assert.equal(f.editor.value, "edited draft");
    assert(f.send.disabled);
    assert.match(f.status.textContent, /unconfirmed/);
    assert.equal(f.actions.length, 1);
  }
});

test("guest remembers an ambiguous in-flight Send across selections without retaining the draft", async () => {
  const reply = deferred();
  const f = fixture(() => reply.promise, { retainUncertainty: true });
  f.view.refresh();
  f.type("old possible action");
  const work = f.click();
  f.select({ sessionID: "ses_other", generation: 2 });
  f.view.refresh();
  f.select({ sessionID: "ses_example", generation: 3 });
  f.view.refresh();
  assert.equal(f.editor.value, "");
  f.type("a new draft");
  reply.settle("unconfirmed");
  await work;
  assert.equal(f.editor.value, "a new draft");
  assert.match(f.status.textContent, /Send unconfirmed/);
  assert(f.send.disabled);
  await f.click();
  assert.equal(f.actions.length, 1);
  f.select({ sessionID: "ses_other", generation: 4 });
  f.view.refresh();
  f.type("another conversation");
  assert(!f.send.disabled);
});

test("guest uncertainty is bounded and fails closed at capacity", async () => {
  const f = fixture(async () => "unconfirmed", { retainUncertainty: true });
  for (let generation = 1; generation <= 64; generation++) {
    f.select({ sessionID: `ses_${generation}`, generation });
    f.view.refresh();
    f.type("possibly sent");
    await f.click();
  }
  f.select({ sessionID: "ses_another", generation: 65 });
  f.view.refresh();
  f.type("new text");
  assert(f.send.disabled);
  assert.match(f.status.textContent, /unavailable.*multiple unconfirmed Sends/);
  await f.click();
  f.select({ sessionID: "ses_1", generation: 66 });
  f.view.refresh();
  assert.match(f.status.textContent, /Send unconfirmed/);
  assert.equal(f.actions.length, 64);
});

test("bad snapshots, a detached mount or moving under a form cannot authorize draft transmission", async () => {
  const f = fixture();
  const valid = { sessionID: "ses_example", generation: 1 };
  for (const invalid of [
    null, { ...valid, sessionID: "ses_example\n" }, { ...valid, sessionID: "ses_../example" },
    { ...valid, generation: -1 }, { ...valid, generation: 2 ** 53 }, { ...valid, generation: "1" },
    () => { throw new Error("not a UI message"); },
  ]) {
    f.select(valid);
    f.view.refresh();
    f.type("owned before selection was invalidated");
    f.select(invalid);
    await f.click();
    f.view.refresh();
    assert(f.mount.hidden);
    assert.equal(f.editor.value, "");
  }
  f.select(valid);
  f.view.refresh();
  f.type("now detached");
  f.mount.remove();
  await f.click();
  assert(f.mount.hidden);
  const form = f.document.createElement("form");
  f.center.append(f.mount, form);
  f.view.refresh();
  f.type("now inside a form");
  form.append(f.mount);
  await f.click();
  assert(f.mount.hidden);
  assert.deepEqual(f.actions, []);

  const occupied = f.document.createElement("div");
  const inside = f.document.createElement("div");
  occupied.id = inside.id = f.mount.id;
  occupied.append(f.document.createElement("p"));
  form.append(inside);
  for (const bad of [null, f.frame, f.transcriptMount, f.mount, occupied, inside]) {
    assert.throws(() => createStudioComposerView(bad, () => valid, () => "queued"), TypeError);
  }
});

// Exercise the real Chat view without enrolling a manager document or exporting
// a production test hook. The fixture never opens a browser, socket or owner.
const managerSource = readFileSync(new URL("../src/oc_box/web_manager_bootstrap.mjs", import.meta.url), "utf8");
const viewStart = managerSource.indexOf("\nconst launch =");
const enrollmentStart = managerSource.indexOf("\nasync function enroll()");
assert(viewStart >= 0 && enrollmentStart > viewStart);
const makeChat = compileFunction(`"use strict";${managerSource.slice(viewStart, enrollmentStart)}\nreturn offerChat;`, [
  "document", "window", "location", "crypto", "performance", "setTimeout", "clearTimeout", "fetch",
]);
const enrollmentEnd = managerSource.indexOf("\nvoid enroll()");
assert(enrollmentEnd > enrollmentStart);
const makeEnrollment = compileFunction(
  `"use strict";${managerSource.slice(viewStart, enrollmentEnd)}\nreturn { enroll, offerApprovedPanels };`,
  ["document", "window", "location", "history", "isSecureContext", "navigator", "fetch"],
);
const managerOrigin = "http://manager." + "a".repeat(32) + ".localhost:13456";
const nativeOrigin = "http://native." + "a".repeat(32) + ".localhost:13457";
const actionURL = managerOrigin + "/oc-box/studio/chat";
const chatRoot = "ses_fixture";
const projection = (text, sessionID = chatRoot) => ({
  sessionID, title: "Original transcript", hasEarlier: false,
  messages: [{ id: "msg_existing", role: "assistant", text, truncated: false }],
});

test("missing or incomplete invitations point to the launcher without sending a request", async () => {
  for (const hash of ["", "#incomplete"]) {
    const launch = { textContent: "" };
    const approval = { hidden: true };
    const elements = {
      "studio-launch": launch,
      "studio-status": { hidden: true },
      "studio-approval-check": approval,
      "studio-approved-panels": { hidden: true },
      "studio-frame": { dataset: { nativeOrigin }, hasChildNodes: () => false },
    };
    const window = {};
    window.top = window;
    const history = { replaceState: (_, __, url) => assert.equal(url, `${managerOrigin}/studio`) };
    const { enroll } = makeEnrollment(
      { getElementById: name => elements[name] ?? null }, window,
      { origin: managerOrigin, pathname: "/studio", search: "", hash },
      history, true, {}, () => assert.fail("incomplete invitations must not enroll"),
    );
    await enroll();
    assert.match(launch.textContent, /one-use Studio link.*launcher terminal/);
    assert(approval.hidden);
  }
});

test("checking before host approval leaves the panels hidden and explains the next step", async () => {
  const launch = { textContent: "" };
  const approval = new Element(null, "button");
  const tabs = { hidden: true };
  const status = { hidden: true };
  const elements = {
    "studio-launch": launch,
    "studio-status": status,
    "studio-approval-check": approval,
    "studio-approved-panels": tabs,
  };
  const { offerApprovedPanels } = makeEnrollment(
    { getElementById: name => elements[name] ?? null },
    new Element(null, "window"), { origin: managerOrigin },
  );
  const view = { checkApproval: async () => null };
  offerApprovedPanels(view, () => true, null, () => assert.fail("unapproved panels activated"));
  await approval.fire("click", true);
  assert(tabs.hidden && status.hidden && !approval.hidden && !approval.disabled);
  assert.match(launch.textContent, /No approved panels.*launcher terminal/);
});

async function managerChat({ readOnly = false, sendOnly = false } = {}) {
  const document = new Element(null, "document");
  document.createElement = tag => new Element(document, tag);
  document.createElementNS = (_, tag) => document.createElement(tag);
  document.body = document.createElement("body");
  document.getElementById = id => document.body.tree.find(node => node.id === id) ?? null;
  document.hidden = false;
  const window = new Element(document, "window");
  function append(parent, tag, id) {
    const node = document.createElement(tag);
    node.id = id;
    parent.append(node);
    return node;
  }
  const host = append(document.body, "div", "studio-frame");
  const choice = append(document.body, "div", "studio-chat-choice");
  choice.dataset = { session: chatRoot };
  const chat = append(choice, "button", "studio-open-chat");
  const stock = append(choice, "button", "studio-open-stock");
  const check = sendOnly ? append(choice, "button", "studio-check-turn") : null;
  const originalStatus = sendOnly ? append(choice, "p", "studio-original-turn-status") : null;
  chat.focus = stock.focus = function () {
    if (!this.disabled) document.activeElement = this;
  };
  append(choice, "p", "studio-view-status");
  const mount = append(document.body, "section", "studio-chat");
  const refresh = append(mount, "button", "studio-refresh-chat");
  const notice = append(mount, "p", "studio-chat-status");
  const transcript = append(mount, "div", "workspace-studio-transcript");
  const composer = readOnly ? null : append(mount, "div", "workspace-studio-composer");
  const draft = readOnly ? append(mount, "textarea", "studio-chat-draft") : null;

  // Model only the lazy frame handshake. Its unsent draft belongs to that
  // fixture document, not the manager DOM.
  const appendFrame = host.append.bind(host);
  host.append = frame => {
    frame.contentWindow = {
      draft: "unsent in Original OpenCode",
      postMessage(_, origin) {
        assert.equal(origin, nativeOrigin);
        frame.fire("load", true);
      },
    };
    appendFrame(frame);
    window.fire("message", true, {
      origin: nativeOrigin, source: frame.contentWindow, data: { originalNonce: "A".repeat(43) },
    });
    frame.fire("load", true);
  };

  const key = Buffer.alloc(32, 1);
  const mac = (privateKey, data) => createHmac("sha256", privateKey).update(data).digest();
  const crypto = { subtle: { sign: (_, key, data) => mac(key, data) } };
  const calls = [], responses = [], timers = new Map();
  let now = 0, serial = 0, live = true;
  function timer(run, delay) {
    timers.set(++serial, { at: now + delay, run });
    return serial;
  }
  function advance(ms) {
    now += ms;
    for (const [id, { at, run }] of [...timers]) {
      if (at <= now && timers.delete(id)) void run();
    }
  }
  async function fetch(url, { method, body, signal, credentials, mode, headers }) {
    const bytes = Buffer.from(body);
    const kind = bytes[4], text = bytes.subarray(37);
    calls.push({ kind, text: text.toString(), signal });
    assert.equal(url, actionURL);
    assert.equal(method, "POST");
    assert.equal(mode, "same-origin");
    assert.equal(credentials, "omit");
    assert.equal(headers["Content-Type"], "application/octet-stream");
    assert.equal(bytes.readUInt32BE(0), calls.length);
    assert.deepEqual(bytes.subarray(5, 37), mac(key, Buffer.concat([
      Buffer.from("oc-box/studio-manager/chat-action/v1\0"), bytes.subarray(0, 5), text,
    ])));
    if (kind !== 2) assert.equal(text.length, 0);
    assert(responses.length, "each observed action must have a fixture response");
    const { value, status } = await responses.shift();
    const payload = new TextEncoder().encode(typeof value === "string" ? value : JSON.stringify(value));
    return { type: "basic", url, status, redirected: false, headers: new Headers({
      "cache-control": "no-store", "content-type": "application/json", "content-length": String(payload.length),
    }), body: new Response(payload).body };
  }
  function reply(value, status = 200) { responses.push({ value, status }); }
  function hold() {
    const result = deferred();
    responses.push(result.promise); // Even a late body after abort must be ignored.
    return value => result.settle({ value, status: 200 });
  }
  const first = projection("verified before Send");
  reply(sendOnly ? { ...first, turnStatus: "none" } : first);
  const offer = makeChat(document, window, { origin: managerOrigin }, crypto, { now: () => now },
    timer, id => timers.delete(id), fetch);
  const modules = [{ createStudioTranscriptView }];
  if (!readOnly) modules.push({ createStudioComposerView });
  offer(modules, key, chatRoot, nativeOrigin, () => live, readOnly, sendOnly);
  await setImmediate();
  assert.match(transcript.textContent, /verified before Send/);
  const editor = draft ?? composer.tree.find(node => node.localName === "textarea");
  const send = composer?.tree.find(node => node.localName === "button");
  const sendStatus = composer?.tree.find(node => node.attrs.get("role") === "status");
  return {
    advance, reply, hold, calls, document, host, chat, stock, refresh, transcript, notice, editor, send, sendStatus,
    check, originalStatus,
    kinds: () => calls.map(({ kind }) => kind),
    loseDocument: () => { live = false; window.fire("popstate", true); },
    pagehide: () => window.fire("pagehide", true),
    type(text) { editor.value = text; editor.fire("input", true); },
    async openOriginal() { reply({ mounted: true }); await stock.fire("click", true); },
  };
}

test("read-only Chat makes only signed reads and keeps two independent drafts", async () => {
  const f = await managerChat({ readOnly: true });
  assert.equal(f.send, undefined);
  assert.equal(f.check, null);
  assert.equal(f.host.children.length, 0);
  f.type("unsent in Chat");
  f.editor.fire("keydown", true, { key: "Enter" });
  await f.stock.fire("click", false);
  assert.deepEqual(f.kinds(), [1]);

  await f.openOriginal();
  assert.equal(f.document.activeElement?.id, f.chat.id);
  const frame = f.host.children[0];
  frame.contentWindow.draft = "unsent in Original";
  await f.chat.fire("click", true);
  assert.equal(f.document.activeElement?.id, f.stock.id);
  f.reply(projection("refreshed read-only transcript"));
  await f.refresh.fire("click", true);
  await setImmediate();
  assert.match(f.transcript.textContent, /refreshed read-only transcript/);
  assert.equal(f.editor.value, "unsent in Chat");
  await f.stock.fire("click", true);
  assert.equal(f.host.children[0], frame);
  assert.equal(frame.contentWindow.draft, "unsent in Original");
  assert.deepEqual(f.kinds(), [1, 3, 1]);
  assert(f.calls.every(({ text }) => text === ""));
  f.pagehide();
  assert.equal(f.editor.value, "");
});

test("Original Check turn sends one signed read and displays status without touching either draft", async () => {
  const f = await managerChat({ sendOnly: true });
  assert(f.check.hidden && f.check.disabled);
  await f.check.fire("click", true);
  assert.deepEqual(f.kinds(), [1]);
  f.type("unsent in Chat");
  await f.openOriginal();
  assert.deepEqual(f.kinds(), [1, 3]);
  const frame = f.host.children[0];
  const original = frame.contentWindow;
  original.draft = "unsent in Original";
  f.chat.focus = f.stock.focus = () => assert.fail("Check turn must not refocus");
  await f.check.fire("click", false);
  assert.deepEqual(f.kinds(), [1, 3]);

  const late = f.hold();
  const checking = f.check.fire("click", true);
  await setImmediate();
  assert(f.check.disabled);
  await f.check.fire("click", true);
  late({ ...projection("private transcript only", chatRoot), turnStatus: "verified" });
  await checking;
  f.advance(6500);

  assert.deepEqual(f.kinds(), [1, 3, 1]);
  assert(f.calls.every(({ text }) => text === ""));
  assert(!f.host.hidden && !f.host.inert);
  assert.equal(f.host.children[0], frame);
  assert.equal(frame.contentWindow, original);
  assert.equal(original.draft, "unsent in Original");
  assert.equal(f.editor.value, "unsent in Chat");
  assert.equal(f.originalStatus.textContent, "Native turn verified.");
  assert(!f.originalStatus.hidden);
  assert.match(f.transcript.textContent, /verified before Send/);
  assert.doesNotMatch(f.document.body.textContent, /private transcript only/);
});

test("Original Check turn declines foreign or malformed status and discards late results", async () => {
  for (const reason of [
    "wrong root", "invalid status", "view switch", "visibility",
    "frame load", "frame window changed", "root binding changed", "document loss",
  ]) {
    const f = await managerChat({ sendOnly: true });
    await f.openOriginal();
    const frame = f.host.children[0];
    const late = f.hold();
    const checking = f.check.fire("click", true);
    await setImmediate();
    if (reason === "view switch") await f.chat.fire("click", true);
    if (reason === "visibility") {
      f.document.hidden = true;
      f.document.fire("visibilitychange", true);
      f.document.hidden = false;
      f.document.fire("visibilitychange", true);
    }
    if (reason === "frame load") frame.fire("load", true);
    if (reason === "frame window changed") frame.contentWindow = {};
    if (reason === "root binding changed") f.chat.parentNode.dataset.session = "ses_foreign";
    if (reason === "document loss") f.loseDocument();
    late({
      ...projection("undisclosed transcript", reason === "wrong root" ? "ses_foreign" : chatRoot),
      turnStatus: reason === "invalid status" ? "raw status" : "verified",
    });
    await checking;
    if (reason === "wrong root" || reason === "invalid status") {
      assert.equal(f.originalStatus.textContent, "The native turn could not be checked.", reason);
    } else {
      assert(f.calls.at(-1).signal.aborted, reason);
      assert.equal(f.originalStatus.textContent, "", reason);
    }
    if (reason === "frame load") {
      assert(f.check.hidden && f.check.disabled);
      await f.check.fire("click", true);
    }
    assert.equal(f.host.children[0], frame, reason);
    assert.deepEqual(f.kinds(), [1, 3, 1], reason);
    assert.doesNotMatch(f.document.body.textContent, /undisclosed transcript|raw status|Native turn verified/, reason);
  }
});

test("Original Check turn never dispatches when visibility is lost during signing", async () => {
  const f = await managerChat({ sendOnly: true });
  await f.openOriginal();
  const checking = f.check.fire("click", true);
  f.document.hidden = true;
  f.document.fire("visibilitychange", true);
  f.document.hidden = false;
  f.document.fire("visibilitychange", true);
  await checking;
  assert.deepEqual(f.kinds(), [1, 3]);
  assert.equal(f.originalStatus.textContent, "");
  assert(!f.host.hidden);
});

test("Send-only Chat displays only fixed status on a checked same-root transcript read", async () => {
  const f = await managerChat({ sendOnly: true });
  assert.equal(f.notice.textContent, "");
  f.type("unsent draft");
  async function refresh(reply) {
    f.reply(reply);
    await f.refresh.fire("click", true);
    await setImmediate();
  }
  for (const [turnStatus, caption] of [
    ["pending", "Native turn pending."],
    ["unconfirmed", "Native turn outcome unconfirmed."],
    ["verified", "Native turn verified."],
  ]) {
    await refresh({ ...projection("verified transcript"), turnStatus });
    assert.equal(f.notice.textContent, caption);
    assert.match(f.transcript.textContent, /verified transcript/);
  }
  for (const reply of [
    projection("missing status must not render"),
    { ...projection("untrusted text must not render"), turnStatus: "raw native data" },
    { ...projection("wrong root must not render", "ses_foreign"), turnStatus: "verified" },
  ]) {
    await refresh(reply);
    assert.match(f.notice.textContent, /could not be verified/);
    assert.match(f.transcript.textContent, /verified transcript/);
  }
  f.advance(6000);
  assert.deepEqual(f.kinds(), [1, 1, 1, 1, 1, 1, 1]);
  assert.equal(f.editor.value, "unsent draft");
  f.reply({ status: "queued", turnStatus: "verified" });
  await f.send.fire("click", true);
  f.advance(6000);
  assert.deepEqual(f.kinds(), [1, 1, 1, 1, 1, 1, 1, 2]);
  assert.match(f.sendStatus.textContent, /Send unconfirmed/);
  assert.match(f.notice.textContent, /could not be verified/);
});

test("manager Chat takes one signed snapshot after queued, without attributing assistant text or changing a new draft", async () => {
  const f = await managerChat();
  assert.equal(f.check, null);
  f.type("exactly one explicit Send");
  await f.send.fire("click", false);
  assert.deepEqual(f.kinds(), [1]);
  f.reply({ status: "queued" });
  await f.send.fire("click", true);
  assert.match(f.sendStatus.textContent, /acknowledged.*Execution is not confirmed/);
  assert.equal(f.editor.value, "");
  f.type("new unsent draft");
  f.reply(projection("new assistant text, no known attribution"));
  f.advance(750);
  await setImmediate();
  assert.match(f.transcript.textContent, /new assistant text/);
  assert.equal(f.editor.value, "new unsent draft");
  assert.match(f.notice.textContent, /does not confirm execution or a reply.*Refresh transcript/);
  f.advance(6500);
  assert.deepEqual(f.kinds(), [1, 2, 1]);
  assert.equal(f.calls[1].text, "exactly one explicit Send");
  f.reply(projection("verified manually"));
  f.refresh.fire("click", true);
  await setImmediate();
  assert.deepEqual(f.kinds(), [1, 2, 1, 1]);
  assert.match(f.transcript.textContent, /verified manually/);
  assert.equal(f.editor.value, "new unsent draft");
});

test("manager Chat cancels a held check on view switch without overlapping reads or moving either draft", async () => {
  const f = await managerChat();
  await f.openOriginal();
  const frame = f.host.children[0];
  f.chat.fire("click", true);
  f.type("send from Chat");
  f.reply({ status: "queued" });
  await f.send.fire("click", true);
  f.type("kept in Chat");
  const late = f.hold();
  f.advance(750);
  await setImmediate();
  f.refresh.fire("click", true);
  await setImmediate();
  assert.deepEqual(f.kinds(), [1, 3, 2, 1]);
  assert(!f.stock.disabled);
  await f.stock.fire("click", true);
  assert(f.calls.at(-1).signal.aborted);
  late(projection("must not be shown after switching"));
  await setImmediate();
  f.chat.fire("click", true);
  f.advance(6000);
  assert.deepEqual(f.kinds(), [1, 3, 2, 1]);
  assert.equal(f.host.children[0], frame);
  assert.equal(frame.contentWindow.draft, "unsent in Original OpenCode");
  assert.equal(f.editor.value, "kept in Chat");
  assert.match(f.transcript.textContent, /verified before Send/);
});

test("manager Chat gives manual refresh precedence and never follows a receipt across visibility loss", async () => {
  for (const reason of ["manual", "hidden before receipt"]) {
    const f = await managerChat();
    f.type("one explicit action");
    const receipt = f.hold();
    const sent = f.send.fire("click", true);
    await setImmediate();
    if (reason === "hidden before receipt") {
      f.document.hidden = true;
      f.document.fire("visibilitychange", true);
      f.document.hidden = false;
      f.document.fire("visibilitychange", true);
    }
    receipt({ status: "queued" });
    await sent;
    if (reason === "manual") {
      f.reply(projection("manual observation"));
      f.refresh.fire("click", true);
      await setImmediate();
      assert.match(f.transcript.textContent, /manual observation/);
    }
    f.advance(750);
    await setImmediate();
    assert.deepEqual(f.kinds(), reason === "manual" ? [1, 2, 1] : [1, 2]);
    assert.match(f.sendStatus.textContent, /acknowledged.*Execution is not confirmed/);
  }
});

test("manager Chat stops following on visibility loss, expiry, owner refusal and wrong-root replies", async () => {
  for (const reason of ["visibility", "navigation", "deadline", "revoked", "wrong root"]) {
    const f = await managerChat();
    f.type(`explicit Send before ${reason}`);
    f.reply({ status: "queued" });
    await f.send.fire("click", true);
    const late = ["visibility", "navigation", "deadline"].includes(reason) ? f.hold() : null;
    if (reason === "revoked") f.reply("unavailable", 403);
    if (reason === "wrong root") f.reply(projection("foreign transcript", "ses_foreign"));
    f.advance(750);
    await setImmediate();
    if (reason === "visibility") {
      f.document.hidden = true;
      f.document.fire("visibilitychange", true);
      f.document.hidden = false;
      f.document.fire("visibilitychange", true);
    }
    if (reason === "navigation") f.loseDocument();
    f.advance(6500);
    if (late) {
      assert(f.calls.at(-1).signal.aborted);
      late(projection("late transcript"));
      await setImmediate();
    }
    assert.deepEqual(f.kinds(), [1, 2, 1], reason);
    assert.match(f.transcript.textContent, /verified before Send/, reason);
  }
});

test("manager Chat leaves manual refresh and the cross-view uncertain-Send fence intact", async () => {
  for (const result of [{ status: "refused" }, { status: "unconfirmed" }, '{"status":"refused","status":"queued"}']) {
    const f = await managerChat();
    f.type("possible original action");
    f.reply(result);
    await f.send.fire("click", true);
    f.advance(750);
    assert.deepEqual(f.kinds(), [1, 2]);
    await f.openOriginal();
    f.chat.fire("click", true);
    f.reply(projection("manual observation after Send"));
    f.refresh.fire("click", true);
    await setImmediate();
    assert.deepEqual(f.kinds(), [1, 2, 3, 1]);
    assert.match(f.transcript.textContent, /manual observation after Send/);
    assert.equal(f.editor.value, "possible original action");
    assert.equal(f.send.disabled, result.status !== "refused");
    if (f.send.disabled) {
      await f.send.fire("click", true);
      assert.deepEqual(f.kinds(), [1, 2, 3, 1]);
    }
  }
});

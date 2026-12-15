import assert from "node:assert/strict";
import { createHmac, webcrypto } from "node:crypto";
import test from "node:test";
import { setImmediate } from "node:timers/promises";
import { createManagerOperationPanels, mountWorkspaceProposals } from "../src/oc_box/web_manager_operation_panels.mjs";

// DOM-shaped fixture with explicit test-only trusted events and no host state.
class Element {
  constructor(document, tag) {
    this.ownerDocument = document;
    this.localName = tag;
    this.children = [];
    this.attributes = new Map();
    this.listeners = new Map();
    this.className = this.copy = this.value = "";
    this.disabled = this.hidden = false;
  }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = nodes; this.copy = ""; }
  hasChildNodes() { return this.children.length > 0 || this.copy !== ""; }
  contains(node) { return this.tree.includes(node); }
  setAttribute(name, value) { this.attributes.set(name, value); }
  set textContent(value) {
    this.replaceChildren();
    this.copy = value;
    if (this.attributes.get("role") === "status") this.ownerDocument.statusChanged?.(value);
  }
  get textContent() { return this.copy + this.children.map(node => node.textContent).join(""); }
  set innerHTML(_) { assert.fail("This view must never parse HTML."); }
  get tree() { return [this, ...this.children.flatMap(child => child.tree)]; }
  addEventListener(type, fn) { this.listeners.set(type, fn); }
  click(isTrusted = true) { this.listeners.get("click")?.({ isTrusted, currentTarget: this }); }
}

const receipt = "12abcd".repeat(8);
const check = "Check status";
const cancel = "Cancel before dispatch";
const archive = "Request: Archive session";
const waiting = "waiting-local-review";
const replies = (state, stage = null) => ({ state, stage });
const actions = {
  settings: [["save-workspace-preferences", "Save workspace preferences"]],
  sessions: [
    ["session-archive", "Archive session"],
    ["session-unarchive", "Unarchive session"],
    ["session-delete-tree", "Delete session tree"],
  ],
  storage: [["workspace-purge", "Purge workspace resources"]],
  backups: [
    ["workspace-backup", "Back up workspace"],
    ["workspace-inspect", "Inspect workspace archive"],
    ["workspace-restore", "Restore workspace"],
    ["session-backup", "Back up sessions"],
    ["session-inspect", "Inspect session archive"],
    ["session-restore", "Restore sessions"],
  ],
};

function fixture(operations = ["session-archive"]) {
  const document = { createElement: tag => new Element(document, tag) };
  const app = document.createElement("section");
  const native = document.createElement("iframe");
  const draft = document.createElement("textarea");
  draft.value = "existing unsent draft";
  native.setAttribute("src", "/existing-native");
  const mount = document.createElement("div");
  app.append(native, draft, mount);
  const calls = [];
  const adapter = (kind) => (...args) => {
    const [value, options] = args;
    assert.equal(args.length, 2);
    assert.deepEqual(Object.keys(options), ["signal"]);
    assert.ok(options.signal instanceof AbortSignal);
    return new Promise((resolve, reject) => calls.push({ kind, value, signal: options.signal, resolve, reject }));
  };
  const opts = { operations, request: adapter("request"), status: adapter("status"), cancel: adapter("cancel") };
  const view = createManagerOperationPanels(mount, opts);
  const buttons = () => mount.tree.filter(node => node.localName === "button");
  const button = label => {
    const node = buttons().find(child => child.textContent === label);
    assert.ok(node, label);
    return node;
  };
  const notice = () => mount.tree.find(child => child.attributes.get("role") === "status")?.textContent;
  return {
    calls, document, app, native, draft, mount, opts, view, buttons, button, notice,
    click(label, trusted = true) { button(label).click(trusted); },
    async respond(value) { calls.at(-1).resolve(value); await Promise.resolve(); },
    async reject() { calls.at(-1).reject(new Error("PRIVATE /host/path passphrase")); await Promise.resolve(); },
    summary() { return calls.map(({ kind, value }) => [kind, value]); },
  };
}

async function openReceipt(f, state, stage) {
  f.view.show("sessions");
  f.click(archive);
  await f.respond(receipt);
  if (state !== undefined) {
    f.click(check);
    await f.respond(replies(state, stage));
  }
}

function deferred() {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return { promise, resolve };
}

const backupWorkspace = "Request: Back up workspace";
const inspectWorkspace = "Request: Inspect workspace archive";
const restoreWorkspace = "Request: Restore workspace";
const restoreSessions = "Request: Restore sessions";
const purgeWorkspace = "Request: Purge workspace resources";
const workspaceLabel = "b".repeat(32);
const workspaceOrigin = `http://manager.${workspaceLabel}.localhost:40101`;
const resultOrigin = `ws://result.${workspaceLabel}.localhost:40103`;
const unconfirmedDelivery = /Archive result delivery was not confirmed/;

async function workspaceFixture({
  archiveResult = resultOrigin, hasWebSocket = true, originalDocument = () => true,
} = {}) {
  const f = fixture([]);
  const mount = f.document.createElement("div");
  mount.dataset = archiveResult === null ? {} : { archiveResult };
  const requests = [], opened = deferred(), proved = deferred(), closed = deferred();
  const seed = Buffer.alloc(32, 12);
  const readKey = await webcrypto.subtle.importKey("raw", seed, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const hmac = (key, domain, ...parts) => {
    const mac = createHmac("sha256", key).update(domain);
    for (const part of parts) mac.update(part);
    return mac.digest();
  };
  const operationKey = hmac(seed, "oc-box/studio-manager/workspace-operation-key/v1\0");
  const challenge = Buffer.alloc(32, 23);
  let proposal, resultKey, readCurrent = true, attempts = 0, nextStatus = deferred(), waitingNotice = null;
  f.document.statusChanged = copy => {
    if (waitingNotice?.expected.test(copy)) {
      waitingNotice.resolve();
      waitingNotice = null;
    }
  };
  class Socket extends EventTarget {
    static OPEN = 1;
    constructor(url, protocol) {
      super();
      attempts++;
      assert.equal(url, `${resultOrigin}/oc-box/studio/archive-result`);
      assert.equal(protocol, "oc-box.archive-result.v1");
      this.protocol = protocol;
      this.readyState = Socket.OPEN;
      this.sent = 0;
      opened.resolve(this);
    }
    send(data) {
      assert.equal(++this.sent, 1);
      assert.deepEqual(Buffer.from(data),
        hmac(resultKey, "oc-box/studio-manager/archive-receiver-prove/v1\0", challenge));
      proved.resolve();
    }
    emit(bytes) {
      this.dispatchEvent(new MessageEvent("message", { data: Uint8Array.from(bytes).buffer }));
    }
    close() { this.readyState = 3; closed.resolve(); }
  }
  const window = Object.assign(new EventTarget(), {
    location: { origin: workspaceOrigin }, navigator: { onLine: true }, crypto: webcrypto, atob, btoa,
    setTimeout, clearTimeout, performance, WebSocket: hasWebSocket ? Socket : undefined,
    async fetch(url, { body, credentials, signal }) {
      const stage = url.split("/").at(-1);
      assert.ok(stage === "propose" || stage === "status");
      assert.equal(url, `${workspaceOrigin}/oc-box/studio/workspace-operation/${stage}`);
      assert.equal(credentials, "omit");
      requests.push(stage);
      const fields = new URLSearchParams(body);
      const token = Buffer.from(fields.get("ticket"), "base64url");
      const word = Buffer.from(fields.get("word"), "base64url");
      assert.equal(token.length, 32);
      assert.equal(word.length, 32);
      assert.deepEqual(Buffer.from(fields.get("proof"), "base64url"),
        hmac(operationKey, `oc-box/studio-manager/workspace-operation-${stage}/v1\0`, token, word));
      const headers = new Headers({ "Cache-Control": "no-store" });
      const base = { type: "basic", url, redirected: false, headers };
      if (stage === "propose") {
        assert.deepEqual(token.subarray(24), Buffer.alloc(8));
        assert.deepEqual(word.subarray(1), Buffer.alloc(31));
        proposal = { token, opcode: word[0] };
        resultKey = hmac(operationKey, "oc-box/studio-manager/workspace-operation-archive-receiver-key/v1\0", token, word);
        return { ...base, status: 204 };
      }
      assert.deepEqual(token, proposal.token);
      const reply = deferred();
      nextStatus.resolve({
        signal,
        respond(code, verified = true) {
          const tag = verified ?
            hmac(operationKey, "oc-box/studio-manager/workspace-operation-result/v1\0", code, token, word) : Buffer.alloc(32);
          headers.set("Content-Type", "text/plain");
          headers.set("Content-Length", "44");
          headers.set("X-Content-Type-Options", "nosniff");
          reply.resolve({ ...base, status: 200, body: new Response(code + tag.toString("base64url")).body });
        },
      });
      nextStatus = deferred();
      return reply.promise;
    },
  });
  const view = await mountWorkspaceProposals(mount, window, readKey, () => readCurrent, originalDocument);
  view.show("backups");
  const button = label => mount.tree.find(node => node.localName === "button" && node.textContent === label);
  return {
    mount, view, button, requests, opened, proved, closed, challenge,
    get attempts() { return attempts; },
    get opcode() { return proposal?.opcode; },
    retireRead() { readCurrent = false; },
    requestStatus() {
      const status = nextStatus.promise;
      button(check).click();
      return status;
    },
    notice(expected) {
      if (expected.test(mount.textContent)) return Promise.resolve();
      assert.equal(waitingNotice, null);
      const ready = deferred();
      waitingNotice = { expected, resolve: ready.resolve };
      return ready.promise;
    },
    result(socket, code, verified = true) {
      const tag = verified ?
        hmac(resultKey, "oc-box/studio-manager/archive-receiver-result/v1\0", challenge, code) : Buffer.alloc(32);
      socket.emit(Buffer.concat([Buffer.from(code), tag]));
      socket.dispatchEvent(new Event("close")); // Processing a received proof can outlive EOF.
    },
  };
}

test("the retained manager offers archive writers only with the exact result receiver", { timeout: 5000 }, async () => {
  for (const options of [{ archiveResult: null },
    { archiveResult: `ws://result.${"a".repeat(32)}.localhost:40103` },
    { archiveResult: `ws://result.${workspaceLabel}.localhost:40101` },
    { archiveResult: resultOrigin + "/other" }, { archiveResult: `ws://result.${workspaceLabel}.localhost:65536` },
    { hasWebSocket: false }, { originalDocument: null }]) {
    const f = await workspaceFixture(options);
    try {
      assert.equal(f.button(backupWorkspace), undefined);
      assert.equal(f.button(restoreWorkspace), undefined);
      assert.equal(f.button(restoreSessions), undefined);
      f.button(inspectWorkspace).click(false);
      assert.deepEqual(f.requests, []);
      f.button(inspectWorkspace).click();
      await f.notice(/Request received\. Check status/);
      assert.equal(f.opcode, 105);
      (await f.requestStatus()).respond("s");
      await f.notice(/The host verified completion/);
      assert.deepEqual(f.requests, ["propose", "status"]);
      assert.equal(f.attempts, 0);
      f.view.show("storage");
      assert.equal(f.button(purgeWorkspace), undefined);
    } finally { f.view.destroy(); }
  }
});

test("the original document watches one archive result without the ordinary grant or a reconnect", { timeout: 5000 }, async () => {
  for (const [result, expected] of [
    ["s", /verified completion/], ["n", /refused the operation/],
    ["u", /could not verify completion/], ["bad", unconfirmedDelivery],
    ["lost", unconfirmedDelivery],
  ]) {
    const f = await workspaceFixture();
    try {
      assert.ok(f.button(backupWorkspace));
      assert.equal(f.button(restoreSessions), undefined);
      f.button(restoreWorkspace).click();
      const socket = await f.opened.promise;
      assert.equal(f.opcode, 114);
      assert.match(f.mount.textContent, /Waiting for the verified archive result/);
      assert.equal(f.button(check).hidden, false);
      f.button(check).click(false);
      socket.emit(f.challenge);
      await f.proved.promise;
      f.retireRead(); // The operation result remains independent of the retired grant.
      if (result === "lost") {
        socket.dispatchEvent(new Event("close"));
      } else {
        f.result(socket, result === "bad" ? "s" : result, result !== "bad");
      }
      await f.closed.promise;
      await f.notice(expected);
      assert.equal(f.button(check).hidden, expected !== unconfirmedDelivery);
      f.button(restoreWorkspace).click();
      assert.equal(f.attempts, 1);
      assert.equal(socket.sent, 1);
      assert.deepEqual(f.requests, ["propose"]);
    } finally { f.view.destroy(); }
  }
});

test("signed pre-handoff status survives receiver loss and a verified refusal dismisses the watcher", { timeout: 5000 }, async () => {
  for (const lostProof of [false, true]) {
    const f = await workspaceFixture();
    try {
      f.button(backupWorkspace).click();
      const socket = await f.opened.promise;
      assert.equal(f.opcode, 98);
      if (lostProof) {
        socket.dispatchEvent(new Event("close")); // No challenge or proof was exchanged.
        await f.notice(unconfirmedDelivery);
        assert.equal(socket.sent, 0);
        assert.doesNotMatch(f.mount.textContent, /refused the operation/);
        (await f.requestStatus()).respond("n", false);
        await f.notice(/Host status could not be verified/);
        assert.doesNotMatch(f.mount.textContent, /refused the operation/);
      } else {
        socket.emit(f.challenge);
        await f.proved.promise;
      }
      (await f.requestStatus()).respond("p");
      await f.notice(/Waiting for local host review/);
      (await f.requestStatus()).respond("r");
      await f.notice(/Local host review is in progress/);
      assert.match(f.mount.textContent, lostProof ? unconfirmedDelivery : /Waiting for the verified archive result/);
      (await f.requestStatus()).respond("n");
      await f.notice(/refused the operation; no mutation was admitted/);
      await f.closed.promise;
      if (!lostProof) f.result(socket, "s"); // A retired watcher cannot replace the signed refusal.
      await setImmediate();
      assert.match(f.mount.textContent, /refused the operation; no mutation was admitted/);
      assert.doesNotMatch(f.mount.textContent, /Waiting for the verified archive result|delivery was not confirmed/);
      assert.equal(f.button(check).hidden, true);
      f.button(check).click();
      f.button(backupWorkspace).click();
      assert.equal(f.attempts, 1);
      assert.deepEqual(f.requests, ["propose", ...Array(lostProof ? 4 : 3).fill("status")]);
    } finally { f.view.destroy(); }
  }
});

test("a verified archive result takes precedence over an in-flight signed status", { timeout: 5000 }, async () => {
  const f = await workspaceFixture();
  try {
    f.button(restoreWorkspace).click();
    const socket = await f.opened.promise;
    socket.emit(f.challenge);
    await f.proved.promise;
    (await f.requestStatus()).respond("s"); // Writer completion is not carried by the proposal lane.
    await f.notice(/Host status could not be verified/);
    assert.doesNotMatch(f.mount.textContent, /The host verified completion/);
    const lateStatus = await f.requestStatus();
    f.result(socket, "s");
    await f.notice(/The host verified completion/);
    assert.equal(lateStatus.signal.aborted, true);
    lateStatus.respond("n");
    await setImmediate();
    assert.match(f.mount.textContent, /The host verified completion/);
    assert.doesNotMatch(f.mount.textContent, /refused the operation|Checking host status/);
    assert.equal(f.button(check).hidden, true);
    f.button(restoreWorkspace).click();
    assert.deepEqual(f.requests, ["propose", "status", "status"]);
    assert.equal(f.attempts, 1);
  } finally { f.view.destroy(); }
});

test("receiver loss around signed handoff leaves delivery unconfirmed without retry", { timeout: 5000 }, async () => {
  for (const lossFirst of [false, true]) {
    const f = await workspaceFixture();
    try {
      f.button(restoreWorkspace).click();
      const socket = await f.opened.promise;
      socket.emit(f.challenge);
      await f.proved.promise;
      const status = await f.requestStatus();
      if (lossFirst) socket.dispatchEvent(new Event("close"));
      status.respond("a");
      await f.notice(/The host approved a handoff, not completion/);
      if (!lossFirst) {
        assert.match(f.mount.textContent, /Waiting for the verified archive result/);
        assert.equal(socket.readyState, 1);
        socket.dispatchEvent(new Event("close"));
      }
      await f.notice(unconfirmedDelivery);
      assert.match(f.mount.textContent, /The host approved a handoff, not completion/);
      assert.doesNotMatch(f.mount.textContent, /The host verified completion|refused the operation/);
      assert.equal(f.button(check).hidden, true);
      f.button(check).click();
      f.button(restoreWorkspace).click();
      assert.deepEqual(f.requests, ["propose", "status"]);
      assert.equal(f.attempts, 1);
      assert.equal(socket.sent, 1);
    } finally { f.view.destroy(); }
  }
});

test("the granted actions are exact, fixed, and idle on mount or navigation", () => {
  const grant = ["workspace-restore", "save-workspace-preferences", "session-unarchive"];
  const f = fixture(grant);
  grant.push("workspace-purge"); // Changing the supplied array cannot change the grant.
  assert.deepEqual(f.mount.children, []);
  for (const [kind, expected] of [
    ["settings", ["Request: Save workspace preferences"]],
    ["sessions", ["Request: Unarchive session"]],
    ["storage", []],
    ["backups", ["Request: Restore workspace"]],
  ]) {
    f.view.show(kind);
    const buttons = f.buttons().filter(node => !node.hidden);
    assert.deepEqual(buttons.map(node => node.textContent), expected);
    assert.ok(buttons.every(node => node.type === "button" && node.className === "workspace-action"));
    for (const node of f.buttons()) node.click(false);
    f.click(check); // Even a test fixture forcing a click cannot use hidden controls.
    f.click(cancel);
  }
  assert.throws(() => f.view.show("__proto__"), TypeError);
  assert.throws(() => createManagerOperationPanels(f.mount, f.opts), TypeError);
  assert.ok(f.mount.tree.some(node => node.className === "workspace-manager-card"));
  assert.ok(f.mount.tree.some(node => node.className === "workspace-manager-toolbar"));
  assert.ok(f.mount.tree.every(node => !["form", "input", "select", "iframe", "script"].includes(node.localName)));
  f.view.show(null);
  assert.throws(() => createManagerOperationPanels(f.mount, f.opts), TypeError);
  f.view.destroy();
  f.view.show("settings");
  assert.deepEqual(f.mount.children, []);
  assert.deepEqual(f.app.children, [f.native, f.draft, f.mount]);
  assert.equal(f.native.attributes.get("src"), "/existing-native");
  assert.equal(f.draft.value, "existing unsent draft");
  assert.deepEqual(f.calls, []);
});

test("all eleven closed operations are routed by their fixed panel action, with no target or approval data", async () => {
  const f = fixture(Object.values(actions).flat().map(([op]) => op));
  for (const [kind, matrix] of Object.entries(actions)) {
    f.view.show(kind);
    assert.deepEqual(f.buttons().filter(node => !node.hidden).map(node => node.textContent),
      matrix.map(([, label]) => `Request: ${label}`));
    for (const [op, label] of matrix) {
      f.click(`Request: ${label}`);
      assert.deepEqual(f.summary().at(-1), ["request", op]);
      await f.respond(null);
      assert.match(f.notice(), /Request was not accepted\. No receipt was allocated\./);
    }
  }
  assert.equal(f.calls.length, 11);
});

test("invalid mounts, adapters, and grants fail closed before creating controls", () => {
  const f = fixture([]);
  let getterRead = false;
  const trap = Object.defineProperty(["session-archive"], "0", {
    get() { getterRead = true; return "session-archive"; },
  });
  const extra = Object.assign(["session-archive"], { path: "/private/path" });
  for (const operations of [undefined, {}, ["__proto__"], ["session-archive", "session-archive"],
    ["/private/path"], [["session-archive"]], Array(1), Array(12).fill("session-archive"), trap, extra]) {
    const mount = f.document.createElement("div");
    assert.throws(() => createManagerOperationPanels(mount, { ...f.opts, operations }), TypeError);
    assert.deepEqual(mount.children, []);
  }
  assert.equal(getterRead, false);
  const filled = f.document.createElement("div");
  filled.textContent = "Do not replace";
  assert.throws(() => createManagerOperationPanels(filled, f.opts), TypeError);
  assert.equal(filled.textContent, "Do not replace");
  assert.throws(() => createManagerOperationPanels(f.document.createElement("iframe"), f.opts), TypeError);
  assert.throws(() => createManagerOperationPanels(f.document.createElement("div"),
    { ...f.opts, cancel: "invalid" }), TypeError);
  assert.deepEqual(f.calls, []);
});

test("one receipt, no polling or duplicate calls, and verified progress through the closed stages", async () => {
  const f = fixture();
  f.view.show("sessions");
  f.click(archive, false);
  assert.deepEqual(f.calls, []);
  f.click(archive);
  assert.match(f.notice(), /Sending request for local host review/);
  assert.ok(f.button(archive).disabled);
  f.click(archive);
  assert.deepEqual(f.summary(), [["request", "session-archive"]]);
  await f.respond(receipt);
  assert.match(f.notice(), /Request received\. Check status/);
  assert.ok(f.button(cancel).hidden);
  assert.equal(f.calls.length, 1);
  const states = [
    [waiting, null, /Waiting for local host review/],
    ["reviewing", null, /Local host review is in progress/],
    ["running", null, /Running on the host/],
    ["running", "preparing", /Last reported host stage: Preparing/],
    ["running", "applying", /Last reported host stage: Applying/],
    ["running", "verifying", /Last reported host stage: Verifying/],
    ["running", "cleanup", /Last reported host stage: Cleaning up/],
    ["completed", "cleanup", /The host verified completion/],
  ];
  for (const [state, stage, expected] of states) {
    const count = f.calls.length;
    f.click(check, false);
    assert.equal(f.calls.length, count);
    f.click(check);
    f.click(check);
    f.click(cancel);
    f.click(archive);
    assert.deepEqual(f.summary().at(-1), ["status", receipt]);
    assert.equal(f.calls.length, count + 1);
    await f.respond(replies(state, stage));
    assert.equal(f.calls.length, count + 1);
    assert.match(f.notice(), expected);
    assert.equal(f.button(cancel).hidden, state !== waiting && state !== "reviewing");
    assert.ok(!f.mount.textContent.includes(receipt));
    assert.ok(f.mount.tree.every(node => !Array.from(node.attributes.values()).includes(receipt)));
  }
  assert.ok(f.button(check).hidden);
  assert.equal(f.button(archive).disabled, false);
  f.click(check);
  f.click(cancel);
  assert.equal(f.calls.length, 1 + states.length);
});

test("browser cancellation requires a trusted click and reports confirmation only from the host", async () => {
  for (const state of [waiting, "reviewing"]) {
    const f = fixture();
    await openReceipt(f, state);
    f.click(cancel, false);
    assert.equal(f.calls.length, 2);
    f.click(cancel);
    assert.match(f.notice(), /Asking the host to cancel/);
    assert.doesNotMatch(f.notice(), /confirmed/);
    assert.deepEqual(f.summary().at(-1), ["cancel", receipt]);
    f.click(cancel);
    f.click(check);
    assert.equal(f.calls.length, 3);
    await f.respond(replies("cancelled"));
    assert.match(f.notice(), /confirmed cancellation before dispatch/);
    assert.ok(f.button(check).hidden && f.button(cancel).hidden);
    assert.equal(f.button(archive).disabled, false);
  }
});

test("cancellation races display the actual host state without implying interruption", async () => {
  for (const [state, stage, copy] of [
    ["running", "applying", /Cancellation cannot stop work after dispatch/],
    ["expired", null, /expired before dispatch/],
    ["completed", "verifying", /host verified completion/],
  ]) {
    const f = fixture();
    await openReceipt(f, "reviewing");
    f.click(cancel);
    await f.respond(replies(state, stage));
    assert.match(f.notice(), /Cancellation was not confirmed/);
    assert.match(f.notice(), copy);
    assert.ok(f.button(cancel).hidden);
    f.click(cancel);
    assert.equal(f.calls.length, 3);
    if (state === "running") {
      f.click(check);
      await f.respond(replies("cancelled")); // Can't regress after dispatch.
      assert.match(f.notice(), /Host status could not be verified/);
      assert.ok(f.button(archive).disabled);
    }
  }
});

test("refusal, failure with possible partial changes, and uncertainty have distinct meanings", async () => {
  for (const [state, copy] of [
    ["refused", /refused the operation; no mutation was admitted/],
    ["failed", /failure\. Partial changes may remain/],
    ["uncertain", /could not verify completion or cleanup/],
  ]) {
    const f = fixture(["session-archive", "workspace-purge"]);
    await openReceipt(f, state);
    assert.match(f.notice(), copy);
    assert.doesNotMatch(f.notice(), /verified completion|confirmed cancellation/);
    assert.equal(f.button(archive).disabled, state === "uncertain");
    assert.ok(f.button(check).hidden && f.button(cancel).hidden);
    f.view.show(null);
    f.view.show("storage");
    assert.match(f.notice(), copy);
    assert.equal(f.button("Request: Purge workspace resources").disabled, state === "uncertain");
    if (state === "uncertain") f.click("Request: Purge workspace resources");
    assert.equal(f.calls.length, 2);
  }
});

test("unverified responses do not leak raw data or claim an outcome", async () => {
  for (const malformed of [undefined, "", "a".repeat(47), "Z".repeat(48), "a".repeat(47) + "\n",
    { receipt, path: "/private" }, 0]) {
    const f = fixture();
    f.view.show("sessions");
    f.click(archive);
    await f.respond(malformed);
    assert.match(f.notice(), /Request acknowledgement was not verified/);
    assert.doesNotMatch(f.mount.textContent, /\/private|12abcd/);
    f.click(archive);
    assert.equal(f.calls.length, 1);
  }
  const f = fixture();
  await openReceipt(f, "reviewing");
  let getterRead = false;
  const trap = Object.defineProperty(replies("completed"), "state", {
    get() { getterRead = true; return "completed"; },
  });
  for (const bad of [trap, null, "completed", { state: "completed" }, { ...replies("completed"), path: "/private" },
    { ...replies("completed"), [Symbol()]: "PRIVATE" }, replies("constructor"), replies("waiting-local-review"),
    replies("running", "constructor"), replies("running", { message: "PRIVATE" }),
    replies("expired", "preparing"), replies("cancelled", "cleanup"), replies("running", "")]) {
    f.click(check);
    await f.respond(bad);
    assert.match(f.notice(), /Host status could not be verified/);
    assert.doesNotMatch(f.mount.textContent, /\/private|PRIVATE|verified completion/);
    assert.ok(f.button(archive).disabled && f.button(cancel).hidden);
  }
  assert.equal(getterRead, false);
  f.click(check);
  await f.respond(replies("reviewing"));
  f.click(cancel);
  await f.respond(replies("reviewing")); // The coordinator cannot acknowledge cancel with a pending state.
  assert.match(f.notice(), /Cancellation could not be verified/);
  assert.ok(f.button(cancel).hidden);
  f.click(check);
  await f.respond(replies("reviewing"));
  f.click(cancel);
  await f.reject();
  assert.match(f.notice(), /Cancellation could not be verified/);
  assert.doesNotMatch(f.mount.textContent, /PRIVATE|\/host\/path|passphrase/);
  assert.ok(f.button(cancel).hidden);
  f.click(check);
  await f.respond(replies("cancelled"));
  assert.match(f.notice(), /confirmed cancellation before dispatch/);
});

test("request transport failure or an abandoned acknowledgement fences further requests", async () => {
  for (const switchPanel of [false, true]) {
    const f = fixture(["session-archive", "workspace-purge"]);
    f.view.show("sessions");
    const stale = f.button(archive);
    stale.click();
    if (switchPanel) {
      f.view.show(null);
      assert.ok(f.calls[0].signal.aborted);
      f.view.show("storage");
      assert.match(f.mount.textContent, /Waiting for the previous browser call to close/);
      stale.click();
      await f.respond(receipt);
    } else {
      await f.reject();
      f.view.show("storage");
    }
    assert.match(f.notice(), /Request acknowledgement was not verified/);
    assert.doesNotMatch(f.mount.textContent, /PRIVATE|\/host\/path|passphrase|12abcd/);
    assert.ok(f.button(check).hidden);
    f.click("Request: Purge workspace resources");
    assert.equal(f.calls.length, 1);
  }
});

test("leaving aborts status or cancel, ignores stale replies, and never replays requests", async () => {
  for (const kind of [check, cancel]) {
    const f = fixture(["session-archive", "workspace-purge"]);
    await openReceipt(f, waiting);
    const stale = f.button(kind);
    stale.click();
    f.view.show(null);
    assert.ok(f.calls.at(-1).signal.aborted);
    f.view.show("storage");
    stale.click();
    f.click(check);
    assert.equal(f.calls.length, 3);
    await f.respond(replies(kind === check ? "completed" : "cancelled"));
    assert.match(f.notice(), /could not be verified/);
    assert.doesNotMatch(f.notice(), /verified completion|confirmed cancellation/);
    assert.ok(f.button(cancel).hidden && f.button("Request: Purge workspace resources").disabled);
    f.click(check);
    assert.deepEqual(f.summary().at(-1), ["status", receipt]);
    await f.respond(replies("running", "cleanup"));
    assert.match(f.notice(), /Running on the host/);
    assert.equal(f.calls.length, 4);
  }
});

test("scope loss clears the mount and aborts every supported type of in-flight call", async () => {
  for (const kind of [archive, check, cancel]) {
    const f = fixture();
    if (kind === archive) f.view.show("sessions");
    else await openReceipt(f, kind === cancel ? waiting : undefined);
    const stale = f.button(kind);
    stale.click();
    const count = f.calls.length;
    f.view.destroy();
    f.view.destroy();
    assert.ok(f.calls.at(-1).signal.aborted);
    await f.respond(kind === archive ? receipt : replies("completed"));
    f.view.show("sessions");
    stale.click();
    assert.equal(f.calls.length, count);
    assert.deepEqual(f.mount.children, []);
    assert.equal(f.draft.value, "existing unsent draft");
  }
});

import assert from "node:assert/strict";
import { createHmac, webcrypto } from "node:crypto";
import test from "node:test";
import { setImmediate } from "node:timers/promises";
import {
  createManagerReadPanels, mountApprovedManagerStatus, mountApprovedManagerWorkspaceReads,
  prepareManagerWorkspaceApproval,
} from "../src/oc_box/web_manager_read_panels.mjs";
import { prepareManagerSettingsProposal } from "../src/oc_box/web_manager_settings_panel.mjs";
import * as sessionPanel from "../src/oc_box/web_manager_session_panel.mjs";

// Deterministic DOM fixture: no browser installation, transport, or host state.
class Element {
  constructor(document, tag) {
    this.ownerDocument = document;
    this.localName = tag;
    this.children = [];
    this.attributes = new Map();
    this.listeners = new Map();
    this.className = this.copy = this.value = "";
    this.disabled = this.hidden = this.focused = false;
  }
  append(...nodes) { this.children.push(...nodes); }
  after(node) {
    const siblings = this.parentNode.children;
    siblings.splice(siblings.indexOf(this) + 1, 0, node);
    node.parentNode = this.parentNode;
    node.isConnected = this.isConnected;
  }
  remove() {
    if (this.parentNode) {
      const siblings = this.parentNode.children;
      siblings.splice(siblings.indexOf(this), 1);
    }
    this.parentNode = null;
    this.isConnected = false;
  }
  replaceChildren(...nodes) { this.children = nodes; this.copy = ""; }
  hasChildNodes() { return this.children.length > 0 || this.copy !== ""; }
  contains(node) { return this.tree.includes(node); }
  setAttribute(name, value) { this.attributes.set(name, value); }
  set textContent(value) {
    this.replaceChildren();
    this.copy = value;
    this.ownerDocument.textChanged?.(this, value);
  }
  get textContent() { return this.copy + this.children.map(node => node.textContent).join(""); }
  set innerHTML(_) { assert.fail("This view must never parse HTML."); }
  get tree() { return [this, ...this.children.flatMap(child => child.tree)]; }
  addEventListener(type, fn) { this.listeners.set(type, fn); }
  emit(type, isTrusted = true) { this.listeners.get(type)?.({ isTrusted, currentTarget: this }); }
  focus() { this.focused = true; }
}

function fixture({ attach = true, window, canFollow } = {}) {
  const document = Object.assign(new EventTarget(), {
    defaultView: window, createElement: tag => new Element(document, tag),
  });
  const app = document.createElement("section");
  const otherControl = document.createElement("div");
  otherControl.textContent = "Existing controls";
  const mount = document.createElement("div");
  app.append(otherControl, mount);
  const calls = [];
  const view = attach ? createManagerReadPanels(mount, {
    canFollow,
    request(query, { signal }) {
      return new Promise((resolve, reject) => calls.push({ query, signal, resolve, reject }));
    },
  }) : null;
  const find = (tag, text) => {
    const node = mount.tree.find(child => child.localName === tag &&
      (text === undefined || child.textContent === text));
    assert.ok(node, `${tag} ${text ?? ""}`);
    return node;
  };
  return {
    calls, document, app, otherControl, mount, view, find,
    click(label, trusted = true) { find("button", label).emit("click", trusted); },
    select(label, value, emit = true) {
      const field = mount.tree.find(node => node.localName === "label" && node.children[0].copy === label);
      assert.ok(field, label);
      const input = field.children[1];
      input.value = value;
      if (emit) input.emit("change");
      return input;
    },
    async respond(value) { calls.at(-1).resolve(value); await Promise.resolve(); },
    async reject(error) { calls.at(-1).reject(error); await Promise.resolve(); },
  };
}

const now = "2026-03-19T13:02:54.001002+00:00";
const status = {
  sampled_at: now, state: "running", project_status: "present", health: null,
  restore_incomplete: false, uptime_seconds: 0, exit_code: null, oom_killed: false, restarts: 0,
  metrics: {
    cpu_percent: 128.25, memory_bytes: 0, memory_limit_bytes: 2048, memory_percent: 0,
    pids: 2, block_read_bytes: 0, block_write_bytes: null,
  },
  effective_limits: { cpu_cores: 0, memory_bytes: null, pids: 64 },
};
const storage = {
  sampled_at: now, project_status: "present", private_home_state: "present",
  writable_layer_bytes: null, rootfs_bytes: null, private_home_bytes: null, project_bytes: null,
};
const timestamp = "2026-03-19T13:02:55.004Z";
const row = (message, level = "debug") => ({ timestamp, level, message });
const activity = [
  row("history.pass command=web stage=foreground-query outcome=success reason=not-needed " +
    "exit_code=0 duration_ms=1234 foreground_queries=3 pending=0 sessions=4"),
  row("lifecycle.notice stage=client", "warn"),
];
const logs = (entries, source = "activity", level = "debug", truncated = false) => ({
  source, level, state: entries.length ? "available" : "empty-or-unavailable", truncated, entries,
});
const dataRows = mount => mount.tree.filter(node => node.localName === "tbody").flatMap(body =>
  body.children.map(tr => tr.children.map(cell => cell.textContent)));
const lookup = mount => Object.fromEntries(dataRows(mount));

function reply(url, value, type) {
  const bytes = Buffer.from(value);
  return {
    status: 200, url, type: "basic", redirected: false,
    headers: new Headers({
      "content-type": type, "content-length": String(bytes.length),
      "cache-control": "no-store", ...(type === "application/json" ?
        { "x-content-type-options": "nosniff" } : {}),
    }),
    body: new Response(bytes).body,
  };
}

function deferred() {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return { promise, resolve };
}

function followClock() {
  let now = 0, serial = 0;
  const timers = new Map();
  return {
    window: Object.assign(new EventTarget(), {
      navigator: { onLine: true },
      performance: { now: () => now },
      setTimeout(run, delay) {
        timers.set(++serial, { at: now + delay, run });
        return serial;
      },
      clearTimeout(id) { timers.delete(id); },
    }),
    advance(ms) {
      now += ms;
      for (const [id, { at, run }] of timers) {
        if (at <= now) { timers.delete(id); run(); }
      }
    },
    get pending() { return timers.size; },
  };
}

test("Copy visible logs writes only the shown approved and filtered projection", async () => {
  const { window } = followClock();
  window.isSecureContext = true;
  const writes = [];
  window.navigator.clipboard = {
    async writeText(text) { writes.push(text); },
    readText() { assert.fail("Logs cannot read the clipboard"); },
  };
  let approved = true;
  const f = fixture({ window, canFollow: () => approved });
  f.view.show("logs");
  const copy = f.find("button", "Copy visible logs");
  copy.emit("click");
  assert.deepEqual(writes, []);
  f.select("Log source", "preparation");
  f.select("Minimum severity", "error");
  f.click("Refresh logs");
  const picked = row("preparation.finished command=web stage=baseline-tools outcome=failure", "error");
  const other = row("preparation.finished command=web stage=native-preflight outcome=failure", "error");
  await f.respond(logs([picked, other], "preparation", "error"));
  const filter = f.find("input");
  filter.value = "BASELINE";
  filter.emit("input");
  copy.emit("click", false);
  f.document.hidden = true;
  copy.emit("click");
  f.document.hidden = false;
  const scroll = f.mount.tree.find(node => node.className.startsWith("workspace-manager-table-scroll"));
  scroll.checkVisibility = () => false;
  copy.emit("click");
  scroll.checkVisibility = () => true;
  assert.deepEqual(writes, []);
  copy.emit("click");
  await Promise.resolve();
  assert.deepEqual(writes, [dataRows(f.mount)[0].join("\t")]);
  assert.match(writes[0], /baseline-tools/);
  assert.doesNotMatch(writes[0], /native-preflight/);
  assert.match(f.mount.textContent, /Visible logs copied/);

  f.select("Minimum severity", "debug", false);
  copy.emit("click");
  f.select("Minimum severity", "error", false);
  filter.value = "NATIVE"; // No render has applied this filter yet.
  copy.emit("click");
  filter.value = "BASELINE";
  approved = false;
  copy.emit("click");
  assert.match(f.mount.textContent, /no longer verified for copying/);
  f.view.show("status");
  copy.emit("click");
  assert.equal(writes.length, 1);
  assert.deepEqual(f.calls.map(call => call.query), [{ kind: "logs", source: "preparation", level: "error" }]);
  f.view.destroy();
});

test("Copy visible logs needs freshness even after reconnect without issuing a read", async () => {
  const clock = followClock();
  clock.window.isSecureContext = true;
  const writes = [];
  clock.window.navigator.clipboard = { async writeText(text) { writes.push(text); } };
  const f = fixture({ window: clock.window });
  f.view.show("logs");
  f.click("Refresh logs");
  clock.window.navigator.onLine = false;
  clock.window.dispatchEvent(new Event("offline"));
  clock.window.navigator.onLine = true;
  clock.window.dispatchEvent(new Event("online"));
  await f.respond(logs(activity)); // Old request settled after reconnect.
  f.click("Copy visible logs");
  assert.deepEqual(writes, []);
  assert.match(f.mount.textContent, /Refresh logs first/);
  assert.equal(f.calls.length, 1);

  f.click("Follow logs");
  await f.respond(logs(activity));
  const table = f.find("table");
  clock.advance(29_000); // A later matching poll revalidates the same displayed rows.
  await f.respond(logs(activity));
  assert.equal(f.find("table"), table);
  f.click("Pause follow");
  clock.advance(1_000);
  f.click("Copy visible logs");
  await Promise.resolve();
  assert.equal(writes.length, 1);
  clock.advance(29_000);
  f.click("Copy visible logs");
  assert.equal(writes.length, 1);
  assert.match(f.mount.textContent, /Refresh logs first/);
  clock.advance(541_000);
  f.click("Refresh logs");
  await f.respond(logs(activity)); // Fresh retained bytes cannot extend the document cutoff.
  f.click("Copy visible logs");
  assert.equal(writes.length, 1);
  assert.equal(f.calls.length, 4);
  assert.equal(clock.pending, 0);
  f.view.destroy();
});

test("Copy visible logs refuses missing, denied and oversized clipboard writes", async () => {
  const { window } = followClock();
  window.isSecureContext = true;
  const f = fixture({ window });
  f.view.show("logs");
  f.click("Refresh logs");
  await f.respond(logs(activity));
  f.click("Copy visible logs");
  assert.match(f.mount.textContent, /Clipboard writing is unavailable/);
  let attempts = 0;
  window.navigator.clipboard = {
    async writeText() {
      attempts++;
      throw new Error("private clipboard error");
    },
  };
  f.click("Copy visible logs");
  await Promise.resolve();
  assert.match(f.mount.textContent, /Clipboard write was not confirmed/);
  assert.doesNotMatch(f.mount.textContent, /private clipboard error/);
  assert.equal(attempts, 1);

  const write = deferred();
  window.navigator.clipboard.writeText = () => write.promise;
  f.click("Copy visible logs");
  assert.ok(f.find("button", "Copy visible logs").disabled);
  const filter = f.find("input");
  filter.value = "lifecycle.notice";
  filter.emit("input");
  write.resolve();
  await Promise.resolve();
  assert.doesNotMatch(f.mount.textContent, /Visible logs copied/);
  assert.equal(f.find("button", "Copy visible logs").disabled, false);
  f.click("Clear filter");

  window.navigator.clipboard.writeText = async () => { attempts++; };
  const metrics = `sessions exported unchanged updated pending interrupted foreground jobs_running
    jobs_completed jobs_error jobs_cancelled shell subagent image video codemode complete_pairs foreground_queries
    background_queries foreground_total_ms foreground_max_ms background_total_ms background_max_ms remaining_ms
    last_complete_age_ms opencode_major opencode_minor opencode_patch`.split(/\s+/u);
  const long = row("history.pass " + metrics.map(name => `${name}=2147483647`).join(" "));
  f.click("Refresh logs");
  await f.respond(logs(Array(100).fill(long)));
  assert.equal(dataRows(f.mount).length, 100);
  f.click("Copy visible logs");
  assert.match(f.mount.textContent, /exceed the clipboard limit/);
  assert.equal(attempts, 1);
  assert.equal(f.calls.length, 2);
  f.view.destroy();
});

test("Logs follow only starts from a trusted gesture and replaces non-overlapping bounded snapshots", async () => {
  const clock = followClock();
  const f = fixture({ window: clock.window });
  f.view.show("logs");
  assert.match(f.mount.textContent, /Follow is off/);
  f.click("Follow logs", false);
  clock.advance(2500);
  assert.equal(f.calls.length, 0);

  f.click("Follow logs");
  assert.deepEqual(f.calls[0].query, { kind: "logs", source: "activity", level: "debug" });
  assert.match(f.mount.textContent, /Following retained workspace log snapshots/);
  f.click("Refresh logs");
  clock.advance(10_000);
  assert.equal(f.calls.length, 1);
  const duplicate = logs([activity[0], activity[0]]);
  await f.respond(duplicate);
  assert.equal(clock.pending, 1);
  assert.equal(dataRows(f.mount).length, 2); // Distinct retained events may display identically.
  const table = f.find("table");

  clock.advance(2499);
  assert.equal(f.calls.length, 1);
  clock.advance(1);
  assert.equal(f.calls.length, 2);
  await f.respond(structuredClone(duplicate));
  assert.equal(f.find("table"), table); // Same snapshot: no DOM churn or append.
  clock.advance(2500);
  const latest = row("lifecycle.notice stage=history-sync", "warn");
  await f.respond(logs([activity[0], latest]));
  assert.deepEqual(dataRows(f.mount).map(row => row[2]), [activity[0].message, latest.message]);
  assert.match(f.mount.textContent, /2 of 2 retained entries shown/);

  f.click("Pause follow");
  assert.match(f.mount.textContent, /Follow paused/);
  clock.advance(20_000);
  assert.equal(f.calls.length, 3);
  f.click("Follow logs");
  assert.equal(f.calls.length, 4);
  f.click("Pause follow"); // Stops scheduling and painting, lets this proof settle.
  assert.equal(f.calls[3].signal.aborted, false);
  await f.respond(logs(activity));
  assert.deepEqual(dataRows(f.mount).map(row => row[2]), [activity[0].message, latest.message]);
  assert.equal(clock.pending, 0);
  f.view.destroy();
});

test("Logs follow stops on selection, view and document hide, offline and the time cap", async () => {
  const clock = followClock();
  const f = fixture({ window: clock.window });
  f.view.show("logs");
  f.click("Follow logs");
  await f.respond(logs(activity));
  f.select("Log source", "preparation");
  f.select("Minimum severity", "error");
  clock.advance(5000);
  assert.equal(f.calls.length, 1);
  assert.equal(clock.pending, 0);
  f.click("Follow logs");
  assert.deepEqual(f.calls[1].query, { kind: "logs", source: "preparation", level: "error" });
  f.view.show("status");
  assert.ok(f.calls[1].signal.aborted);
  await f.respond(logs([], "preparation", "error"));
  f.view.show("logs");
  assert.match(f.mount.textContent, /Follow is off/);
  clock.advance(5000);
  assert.equal(f.calls.length, 2);

  f.click("Follow logs");
  f.document.hidden = true;
  f.document.dispatchEvent(new Event("visibilitychange"));
  assert.ok(f.calls[2].signal.aborted);
  await f.respond(logs(activity));
  assert.equal(dataRows(f.mount).length, 0);
  f.document.hidden = false;
  f.document.dispatchEvent(new Event("visibilitychange"));
  clock.advance(5000);
  assert.equal(f.calls.length, 3);

  f.click("Follow logs");
  await f.respond(logs(activity));
  clock.window.navigator.onLine = false;
  clock.window.dispatchEvent(new Event("offline"));
  assert.match(f.mount.textContent, /Follow stopped: Logs is hidden or the browser is offline/);
  clock.window.navigator.onLine = true;
  clock.window.dispatchEvent(new Event("online"));
  clock.advance(5000);
  assert.equal(f.calls.length, 4);

  f.click("Follow logs");
  await f.respond(logs(activity));
  clock.advance(600_000);
  assert.match(f.mount.textContent, /Follow stopped at this view’s time limit/);
  f.click("Follow logs");
  assert.equal(f.calls.length, 5);
  assert.equal(clock.pending, 0);
  f.view.destroy();
});

async function exercisePairedLogsFollow(hideDuringChallenge) {
  const clock = followClock();
  const f = fixture({ attach: false, window: clock.window });
  const origin = `http://manager.${"e".repeat(32)}.localhost:40127`;
  f.mount.isConnected = true;
  f.mount.parentNode = f.app;
  const slot = Buffer.alloc(32, 0x45), seed = Buffer.alloc(32, 0x67);
  const enrollmentKey = await webcrypto.subtle.importKey("raw", seed,
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const key = createHmac("sha256", seed).update("oc-box/studio-manager/read-key/v1\0").update(slot).digest();
  const requests = [];
  const tokens = ["approval", "logs/preparation/error", "logs/preparation/error", "logs/preparation/error"];
  const marker = row("preparation.finished command=web stage=baseline-tools outcome=failure", "error");
  const results = [{ capabilities: ["logs"] }, logs([], "preparation", "error"),
    logs([marker], "preparation", "error")];
  const confirmations = results.map(() => deferred());
  const window = Object.assign(clock.window, {
    document: f.document,
    location: { origin, href: `${origin}/studio` },
    isSecureContext: true,
    crypto: webcrypto, CryptoKey: enrollmentKey.constructor, atob, btoa,
    fetch(url, { signal, body, headers, ...common }) {
      const step = requests.length, round = Math.floor(step / 2), confirm = Boolean(step % 2);
      requests.push(url);
      const token = tokens[round];
      assert.equal(url, `${origin}/oc-box/studio/read/${confirm ? "confirm" : "challenge"}/${token}`);
      assert.equal(signal.aborted, false);
      assert.deepEqual(common, {
        method: "POST", mode: "same-origin", credentials: "omit", redirect: "error",
        cache: "no-store", referrerPolicy: "origin",
      });
      const nonce = Buffer.alloc(32, round + 1), word = nonce.toString("base64url");
      if (round === results.length) {
        assert.equal(confirm, false);
        if (!hideDuringChallenge) throw new Error("private diagnostic after expiry");
        // Visibility can already be false before the browser delivers
        // visibilitychange. Do not send confirmation for this challenge.
        f.document.hidden = true;
        return reply(url, word, "text/plain");
      }
      if (!confirm) {
        assert.equal(body, undefined);
        assert.equal(headers, undefined);
        return reply(url, word, "text/plain");
      }
      const proof = createHmac("sha256", key).update(`oc-box/studio-manager/read-proof/v1\0${token}\0`)
        .update(nonce).digest("base64url");
      assert.equal(body, `challenge=${word}&proof=${proof}`);
      assert.deepEqual(headers, { "Content-Type": "application/x-www-form-urlencoded" });
      confirmations[round].resolve();
      return reply(url, JSON.stringify(results[round]), "application/json");
    },
  });
  window.top = window;
  const view = await prepareManagerWorkspaceApproval(f.mount, {
    enrollmentKey, slot: slot.toString("base64url"),
  });
  try {
    view.show("logs");
    assert.deepEqual(f.mount.children, []);
    assert.deepEqual(requests, []);
    assert.deepEqual(await view.checkApproval(), ["logs"]);
    view.show("logs");
    f.select("Log source", "preparation");
    f.select("Minimum severity", "error");
    f.click("Follow logs");
    await confirmations[1].promise;
    await setImmediate();
    assert.match(f.mount.textContent, /No entries at this severity/);
    clock.advance(2500);
    await confirmations[2].promise;
    await setImmediate();
    assert.deepEqual(dataRows(f.mount).map(row => row[2]), [marker.message]);

    clock.advance(2500);
    await setImmediate();
    assert.match(f.mount.textContent, /Follow stopped: the snapshot could not be verified/);
    assert.doesNotMatch(f.mount.textContent, /private diagnostic/);
    if (hideDuringChallenge) {
      f.document.hidden = false;
      f.document.dispatchEvent(new Event("visibilitychange"));
    }
    clock.advance(20_000);
    f.click("Follow logs");
    assert.equal(requests.length, 7);
    assert.equal(clock.pending, 0);
  } finally { view.destroy(); }
}

for (const [reason, hideDuringChallenge] of [
  ["host refusal", false], ["loss of visibility before confirmation", true],
]) {
  test(`Paired Logs follow signs fresh snapshots and stops at ${reason}`, { timeout: 3000 },
    () => exercisePairedLogsFollow(hideDuringChallenge));
}

test("Settings form stays hidden until its independent signed host-arm check", { timeout: 3000 }, async () => {
  const f = fixture({ attach: false });
  const origin = `http://manager.${"d".repeat(32)}.localhost:40126`;
  f.mount.isConnected = true;
  f.mount.parentNode = f.app;
  const seed = Buffer.alloc(32, 0x4a), slot = Buffer.alloc(32, 0x7f);
  const enrollmentKey = await webcrypto.subtle.importKey("raw", seed,
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const settingsKey = createHmac("sha256", seed).update("oc-box/studio-manager/settings-key/v1\0")
    .update(slot).digest();
  const nonces = [Buffer.alloc(32, 0x23), Buffer.alloc(32, 0x24)];
  const stages = ["availability", "challenge", "challenge", "propose", "continue"];
  const calls = [];
  const acknowledged = deferred();
  const window = Object.assign(new EventTarget(), {
    document: f.document,
    location: { origin, href: `${origin}/studio` },
    isSecureContext: true,
    navigator: {},
    crypto: webcrypto, CryptoKey: enrollmentKey.constructor, atob, btoa,
    setTimeout, clearTimeout, performance,
    fetch(url, { signal, body, headers, ...common }) {
      const step = calls.length;
      calls.push(url);
      const stage = stages[step];
      assert.equal(url, `${origin}/oc-box/studio/settings/${stage}`);
      assert.equal(signal.aborted, false);
      assert.deepEqual(common, {
        method: "POST", mode: "same-origin", credentials: "omit", redirect: "error",
        cache: "no-store", referrerPolicy: "origin",
      });
      let word;
      if (stage === "availability") {
        const [challenge] = new URLSearchParams(body).values();
        const nonce = Buffer.from(challenge, "base64url");
        assert.equal(nonce.length, 32);
        const expected = createHmac("sha256", settingsKey)
          .update("oc-box/studio-manager/settings-availability-request/v1\0").update(nonce)
          .digest("base64url");
        assert.equal(body, `challenge=${challenge}&proof=${expected}`);
        assert.deepEqual(headers, { "Content-Type": "application/x-www-form-urlencoded" });
        word = createHmac("sha256", settingsKey)
          .update("oc-box/studio-manager/settings-availability-armed/v1\0").update(nonce)
          .digest("base64url");
      } else if (stage === "challenge") {
        assert.equal(body, undefined);
        assert.equal(headers, undefined);
        if (step === 1) throw new Error("/private/diagnostic");
        word = nonces[0].toString("base64url");
      } else {
        const nonce = nonces[step - 3];
        const proof = createHmac("sha256", settingsKey)
          .update(`oc-box/studio-manager/settings-${stage}/v1\0`).update("01---\0").update(nonce)
          .digest("base64url");
        assert.equal(body, `choices=01---&challenge=${nonce.toString("base64url")}&proof=${proof}`);
        assert.deepEqual(headers, { "Content-Type": "application/x-www-form-urlencoded" });
        word = nonces[1].toString("base64url");
      }
      if (stage === "continue") {
        acknowledged.resolve();
        return { status: 204, url, type: "basic", redirected: false,
          headers: new Headers({ "cache-control": "no-store" }) };
      }
      const response = reply(url, word, "text/plain");
      response.headers.set("X-Content-Type-Options", "nosniff");
      return response;
    },
  });
  window.top = window;
  f.document.defaultView = window;
  const view = await prepareManagerSettingsProposal(f.mount, { enrollmentKey, slot: slot.toString("base64url") });
  try {
    assert.deepEqual(Object.keys(view), ["show", "hide", "destroy", "checkAvailability"]);
    assert.equal(view.show(), false);
    assert.deepEqual(f.mount.children, []);
    assert.deepEqual(calls, []);
    assert.equal(await view.checkAvailability(), true);
    assert.equal(await view.checkAvailability(), false); // No repeated request.
    assert.equal(view.show(), true);
    assert.deepEqual(f.mount.tree.filter(node => node.localName === "select").map(node => node.value),
      ["-", "-", "-", "-", "-"]);
    f.click("Request host review");
    assert.match(f.mount.textContent, /No changes selected; no request was sent/);
    f.select("Host file drops", "0");
    f.select("Host clipboard import", "1");
    f.click("Request host review", false);
    assert.equal(calls.length, 1);
    f.click("Request host review");
    await setImmediate();
    assert.match(f.mount.textContent, /refused or could not be verified/);
    assert.doesNotMatch(f.mount.textContent, /private\/diagnostic/);

    f.click("Request host review");
    await acknowledged.promise;
    await setImmediate();
    assert.match(f.mount.textContent, /independent review\. This does not confirm a save/);
    assert.ok(f.find("button", "Request host review").disabled);
    f.click("Request host review");
    assert.equal(calls.length, 5);
    assert.equal(f.otherControl.textContent, "Existing controls");
  } finally { view.destroy(); }
});

test("Approved Status uses the original document's WebCrypto proof and discards a late exchange", { timeout: 3000 }, async () => {
  const f = fixture({ attach: false });
  const origin = `http://manager.${"a".repeat(32)}.localhost:40123`;
  const challengePath = `${origin}/oc-box/studio/read/challenge/status`;
  const confirmPath = `${origin}/oc-box/studio/read/confirm/status`;
  f.mount.isConnected = true;
  f.mount.parentNode = f.app;
  const requests = [];
  const nonce = Buffer.alloc(32, 0x7d);
  const slot = Buffer.alloc(32, 0xee);
  const seed = Buffer.alloc(32, 0x23);
  const key = await webcrypto.subtle.importKey("raw", seed,
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const nonceWord = nonce.toString("base64url");
  const confirmed = deferred();
  const secondChallenge = deferred();
  const late = deferred();
  const window = Object.assign(new EventTarget(), {
    document: f.document,
    location: { origin, href: `${origin}/studio` },
    isSecureContext: true,
    navigator: {},
    crypto: webcrypto, CryptoKey: key.constructor, atob, btoa,
    setTimeout, clearTimeout, performance,
    fetch(url, options) {
      requests.push({ url, options });
      if (requests.length === 1) return reply(url, nonceWord, "text/plain");
      if (requests.length === 2) {
        confirmed.resolve();
        return reply(url, JSON.stringify(status), "application/json");
      }
      if (requests.length === 3) {
        secondChallenge.resolve();
        return late.promise;
      }
      assert.fail("Unexpected request after document loss");
    },
  });
  window.top = window;
  f.document.defaultView = window;
  const view = await mountApprovedManagerStatus(f.mount, {
    enrollmentKey: key, slot: slot.toString("base64url"),
  });
  try {
    f.click("Refresh status", false);
    assert.deepEqual(requests, []);
    f.click("Refresh status");
    await confirmed.promise;
    await setImmediate();
    assert.deepEqual(requests.map(call => call.url), [challengePath, confirmPath]);
    for (const { options: { signal, body, headers, ...common } } of requests) {
      assert.equal(signal.aborted, false);
      assert.deepEqual(common, {
        method: "POST", mode: "same-origin", credentials: "omit", redirect: "error",
        cache: "no-store", referrerPolicy: "origin",
      });
    }
    assert.equal(requests[0].options.body, undefined);
    assert.equal(requests[0].options.headers, undefined);
    const derived = createHmac("sha256", seed).update("oc-box/studio-manager/read-key/v1\0")
      .update(slot).digest();
    const proof = createHmac("sha256", derived).update("oc-box/studio-manager/read-proof/v1\0status\0")
      .update(nonce).digest("base64url");
    assert.deepEqual(requests[1].options.headers, { "Content-Type": "application/x-www-form-urlencoded" });
    assert.equal(requests[1].options.body, `challenge=${nonceWord}&proof=${proof}`);
    assert.equal(lookup(f.mount)["Container state"], "Running");
    assert.equal(lookup(f.mount)["CPU (100% = one core)"], "128.25%");

    f.click("Refresh status");
    await secondChallenge.promise;
    window.dispatchEvent(new Event("pagehide"));
    late.resolve(reply(challengePath, nonceWord, "text/plain")); // Transport ignores abort.
    await setImmediate();
    assert.equal(requests[2].options.signal.aborted, true);
    assert.equal(requests.length, 3); // No late proof, fallback, or retry.
    view.show(); // A restored document cannot rebind the retired read key.
    assert.deepEqual(f.mount.children, []);
    assert.equal(f.otherControl.textContent, "Existing controls");
  } finally { view.destroy(); }
});

test("Approved workspace panels sign only their exact reads, with no automatic Measure or late paint", { timeout: 3000 }, async () => {
  const f = fixture({ attach: false });
  const origin = `http://manager.${"b".repeat(32)}.localhost:40124`;
  f.mount.isConnected = true;
  f.mount.parentNode = f.app;
  const slot = Buffer.alloc(32, 0xab);
  const seed = Buffer.alloc(32, 0xcd);
  const key = await webcrypto.subtle.importKey("raw", seed,
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const derived = createHmac("sha256", seed).update("oc-box/studio-manager/read-key/v1\0")
    .update(slot).digest();
  const requests = [];
  const late = deferred();
  const preparation = row("preparation.finished command=web stage=baseline-tools outcome=failure", "error");
  const plan = [
    ["logs/preparation/error", logs([preparation], "preparation", "error")],
    ["storage", storage],
    ["measure", { ...storage, rootfs_bytes: 4096, project_bytes: 0 }],
    ["logs/activity/debug", late.promise],
  ].map(([token, data], index) => ({
    token, data, nonce: Buffer.alloc(32, index + 1), confirmed: deferred(),
  }));
  const window = Object.assign(new EventTarget(), {
    document: f.document,
    location: { origin, href: `${origin}/studio` },
    isSecureContext: true,
    navigator: {},
    crypto: webcrypto, CryptoKey: key.constructor, atob, btoa,
    setTimeout, clearTimeout, performance,
    fetch(url, options) {
      const step = requests.length;
      requests.push({ url, options });
      const expected = plan[Math.floor(step / 2)];
      assert.ok(expected, "No retries, fallback, or unapproved reads");
      const confirm = Boolean(step % 2);
      assert.equal(url, `${origin}/oc-box/studio/read/${confirm ? "confirm" : "challenge"}/${expected.token}`);
      const { signal, body, headers, ...common } = options;
      assert.equal(signal.aborted, false);
      assert.deepEqual(common, {
        method: "POST", mode: "same-origin", credentials: "omit", redirect: "error",
        cache: "no-store", referrerPolicy: "origin",
      });
      const nonceWord = expected.nonce.toString("base64url");
      if (!confirm) {
        assert.equal(body, undefined);
        assert.equal(headers, undefined);
        return reply(url, nonceWord, "text/plain");
      }
      const proof = createHmac("sha256", derived).update(`oc-box/studio-manager/read-proof/v1\0${expected.token}\0`)
        .update(expected.nonce).digest("base64url");
      assert.equal(body, `challenge=${nonceWord}&proof=${proof}`);
      assert.deepEqual(headers, { "Content-Type": "application/x-www-form-urlencoded" });
      expected.confirmed.resolve();
      return Promise.resolve(expected.data).then(value => reply(url, JSON.stringify(value), "application/json"));
    },
  });
  window.top = window;
  f.document.defaultView = window;
  const options = { enrollmentKey: key, slot: slot.toString("base64url") };
  await assert.rejects(mountApprovedManagerWorkspaceReads(f.mount, {
    ...options, capabilities: ["logs", "measure"],
  }), /Approved workspace reads are not available/);
  const view = await mountApprovedManagerWorkspaceReads(f.mount, {
    ...options, capabilities: ["logs", "storage", "storage-measure"],
  });
  async function complete(index) {
    await plan[index].confirmed.promise;
    await setImmediate();
  }
  try {
    view.show("status"); // Not in the foreground-approved list.
    assert.deepEqual(f.mount.children, []);
    view.show("logs");
    f.select("Log source", "journald");
    f.click("Refresh logs");
    f.select("Log source", "preparation");
    f.select("Minimum severity", "debug/../error");
    f.click("Refresh logs");
    f.select("Minimum severity", "error");
    f.find("input").value = "baseline-tools"; // Local-only literal filter.
    assert.deepEqual(requests, []);
    f.click("Refresh logs");
    await complete(0);
    assert.deepEqual(dataRows(f.mount).map(row => row[2]), [preparation.message]);

    view.show("storage");
    f.click("Measure usage", false);
    assert.equal(requests.length, 2);
    f.click("Refresh storage");
    await complete(1);
    assert.equal(requests.length, 4);
    assert.equal(lookup(f.mount)["Project size"], "Unknown");
    f.click("Measure usage");
    await complete(2);
    assert.equal(lookup(f.mount)["Project size"], "0 B");

    view.show("logs");
    f.click("Refresh logs");
    await plan[3].confirmed.promise;
    f.select("Log source", "preparation");
    f.select("Log source", "activity");
    assert.equal(requests[7].options.signal.aborted, true);
    late.resolve(logs(activity)); // Transport ignores abort and delivers the old result.
    await setImmediate();
    assert.equal(dataRows(f.mount).length, 0);
    assert.match(f.mount.textContent, /Log selection changed/);
    f.click("Refresh logs");
    await setImmediate();
    assert.equal(requests.length, 8); // Uncertain exchange does not rebind the key.
    assert.equal(f.otherControl.textContent, "Existing controls");
  } finally { view.destroy(); }
});

test("Approved Sessions signs only the recent metadata operation and discards a late snapshot", { timeout: 3000 }, async () => {
  const f = fixture({ attach: false });
  const origin = `http://manager.${"c".repeat(32)}.localhost:40125`;
  f.mount.isConnected = true;
  f.mount.parentNode = f.app;
  const slot = Buffer.alloc(32, 0x45);
  const seed = Buffer.alloc(32, 0x67);
  const enrollmentKey = await webcrypto.subtle.importKey("raw", seed,
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const key = createHmac("sha256", seed).update("oc-box/studio-manager/read-key/v1\0").update(slot).digest();
  const challengePath = `${origin}/oc-box/studio/read/challenge/sessions`;
  const confirmPath = `${origin}/oc-box/studio/read/confirm/sessions`;
  const catalog = {
    sessions: [
      { id: "ses_archived", title: "<em>Literal title", child: false, archived: true },
      { id: "ses_child", title: "Synthetic child", child: true, archived: false },
    ],
    hasEarlier: true,
  };
  const requests = [];
  const confirmed = [deferred(), deferred()];
  const late = deferred();
  const window = Object.assign(new EventTarget(), {
    document: f.document,
    location: { origin, href: `${origin}/studio` },
    isSecureContext: true,
    navigator: {},
    crypto: webcrypto, CryptoKey: enrollmentKey.constructor, atob, btoa,
    setTimeout, clearTimeout, performance,
    fetch(url, { signal, body, headers, ...common }) {
      const step = requests.length;
      requests.push({ signal, url });
      assert.deepEqual(common, {
        method: "POST", mode: "same-origin", credentials: "omit", redirect: "error",
        cache: "no-store", referrerPolicy: "origin",
      });
      assert.ok(step < 4, "No repeat, fallback, or rebind after cancellation");
      const round = Math.floor(step / 2);
      const nonce = Buffer.alloc(32, 10 + round);
      const word = nonce.toString("base64url");
      if (step % 2 === 0) {
        assert.equal(url, challengePath);
        assert.equal(body, undefined);
        assert.equal(headers, undefined);
        return reply(url, word, "text/plain");
      }
      assert.equal(url, confirmPath);
      const proof = createHmac("sha256", key).update("oc-box/studio-manager/read-proof/v1\0sessions\0")
        .update(nonce).digest("base64url");
      assert.equal(body, `challenge=${word}&proof=${proof}`);
      assert.deepEqual(headers, { "Content-Type": "application/x-www-form-urlencoded" });
      confirmed[round].resolve();
      return round === 0 ? reply(url, JSON.stringify(catalog), "application/json") : late.promise;
    },
  });
  window.top = window;
  f.document.defaultView = window;
  const view = await mountApprovedManagerWorkspaceReads(f.mount, {
    enrollmentKey, slot: slot.toString("base64url"), capabilities: ["sessions"],
  });
  try {
    assert.deepEqual(Object.keys(view), ["show", "hide", "destroy"]);
    view.show("status"); // Unapproved panel, no access.
    assert.deepEqual(f.mount.children, []);
    view.show("sessions");
    f.click("Refresh sessions", false);
    assert.deepEqual(requests, []);
    f.click("Refresh sessions");
    await confirmed[0].promise;
    await setImmediate();
    assert.deepEqual(dataRows(f.mount), [
      ["<em>Literal title", "ses_archived", "Root", "Archived"],
      ["Synthetic child", "ses_child", "Child", "Not archived"],
    ]);
    assert.match(f.mount.textContent, /Earlier sessions may not be shown/);
    assert.deepEqual(f.mount.tree.filter(node => node.localName === "button").map(node => node.textContent),
      ["Refresh sessions", "Cancel request"]);
    assert.ok(!f.mount.tree.some(node => node.localName === "a"));

    f.click("Refresh sessions");
    await confirmed[1].promise;
    view.hide();
    view.show("sessions");
    late.resolve(reply(confirmPath, JSON.stringify(catalog), "application/json"));
    await setImmediate();
    assert.equal(requests[3].signal.aborted, true);
    assert.deepEqual(dataRows(f.mount), []);
    f.click("Refresh sessions");
    await setImmediate();
    assert.equal(requests.length, 4);
    assert.equal(f.otherControl.textContent, "Existing controls");
  } finally { view.destroy(); }
});

test("Paired Sessions Favorites stay local across signed page steps and a refused revalidation", { timeout: 3000 }, async () => {
  const f = fixture({ attach: false });
  const origin = `http://manager.${"f".repeat(32)}.localhost:40128`;
  f.mount.isConnected = true;
  f.mount.parentNode = f.app;
  const slot = Buffer.alloc(32, 0x45), seed = Buffer.alloc(32, 0x67);
  const enrollmentKey = await webcrypto.subtle.importKey("raw", seed,
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const key = createHmac("sha256", seed).update("oc-box/studio-manager/read-key/v1\0").update(slot).digest();
  const requests = [];
  const record = i => ({ id: `ses_row_${i}`, title: `Fixture ${i}`, child: i === 16,
    archived: i === 16, parent: i === 16 ? "ses_row_0" : null });
  const first = Array.from({ length: 16 }, (_, i) => record(i));
  const steps = [
    { token: "approval", raw: { capabilities: ["sessions"] } },
    { token: "sessions", raw: { sessions: first, page: 0, total: 17 } },
    { token: "sessions/older", raw: { sessions: [record(16)], page: 1, total: 17 } },
    { token: "sessions/newer", raw: { sessions: first, page: 0, total: 17 } },
    { token: "sessions/older", raw: { sessions: [record(16), record(17)], page: 1, total: 18 } },
  ].map((step, index) => ({ ...step, nonce: Buffer.alloc(32, index + 1), reply: deferred() }));
  const window = Object.assign(new EventTarget(), {
    document: f.document,
    location: { origin, href: `${origin}/studio` },
    isSecureContext: true,
    navigator: {},
    crypto: webcrypto, CryptoKey: enrollmentKey.constructor, atob, btoa,
    setTimeout, clearTimeout, performance,
    fetch(url, { signal, body, headers, ...common }) {
      const offset = requests.length, round = Math.floor(offset / 2);
      const { token, raw, nonce, reply: confirmed } = steps[round];
      requests.push(url);
      const confirm = Boolean(offset % 2);
      assert.equal(url, `${origin}/oc-box/studio/read/${confirm ? "confirm" : "challenge"}/${token}`);
      assert.equal(signal.aborted, false);
      assert.deepEqual(common, {
        method: "POST", mode: "same-origin", credentials: "omit", redirect: "error",
        cache: "no-store", referrerPolicy: "origin",
      });
      const word = nonce.toString("base64url");
      if (!confirm) {
        assert.equal(body, undefined);
        assert.equal(headers, undefined);
        return reply(url, word, "text/plain");
      }
      const mac = createHmac("sha256", key).update(`oc-box/studio-manager/read-proof/v1\0${token}\0`)
        .update(nonce);
      if (token.startsWith("sessions/")) mac.update(steps[round - 1].nonce);
      assert.equal(body, `challenge=${word}&proof=${mac.digest("base64url")}`);
      assert.deepEqual(headers, { "Content-Type": "application/x-www-form-urlencoded" });
      confirmed.resolve();
      return reply(url, JSON.stringify(token === "approval" ? raw : { ...raw, view: word }), "application/json");
    },
  });
  window.top = window;
  f.document.defaultView = window;
  const terminal = f.document.createElement("div");
  Object.assign(terminal, { hidden: true, isConnected: true, parentNode: f.mount.parentNode });
  let terminalAuthority, terminalClosed = false;
  const terminalViews = [];
  const view = await prepareManagerWorkspaceApproval(f.mount, {
    enrollmentKey, slot: slot.toString("base64url"),
    terminalOptions: {
      mount: terminal, session: "ses_host_root", current: () => true,
      attach(target, authority) {
        assert.equal(target, terminal);
        assert.equal(terminalAuthority, undefined);
        terminalAuthority = authority;
        return { show: visible => terminalViews.push(visible), destroy() { terminalClosed = true; } };
      },
    },
  });
  async function complete(index) {
    await steps[index].reply.promise;
    await setImmediate();
  }
  function star(i) {
    const control = f.mount.tree.find(node =>
      node.attributes.get("aria-label") === `Favorite: Fixture ${i} (ses_row_${i})`);
    assert.ok(control);
    return control;
  }
  const favoritesOnly = () => f.mount.tree.find(node => node.type === "checkbox");
  try {
    view.show("sessions");
    assert.deepEqual(f.mount.children, []);
    assert.equal(terminalAuthority, undefined);
    assert.deepEqual(await view.checkApproval(), ["sessions", "terminals"]);
    assert.equal(terminalAuthority.current(), true);
    const tag = (domain, ...parts) => {
      const digest = createHmac("sha256", key).update(`oc-box/studio-manager/terminal-${domain}/v1\0`);
      for (const part of parts) digest.update(part);
      return digest.digest();
    };
    const nonce = Buffer.alloc(32, 99);
    assert.deepEqual(Buffer.from(await terminalAuthority.sign()), tag("challenge"));
    assert.deepEqual(
      Buffer.from(await terminalAuthority.sign(nonce)), tag("selection", nonce, "ses_host_root"),
    );
    view.show("terminals");
    assert.equal(terminalViews.at(-1), true);
    view.show("sessions");
    assert.equal(terminalViews.at(-1), false);
    assert.equal(terminalClosed, false);
    f.click("Refresh sessions");
    await complete(1);
    assert.equal(dataRows(f.mount).length, 16);
    assert.ok(f.find("button", "Newer sessions").disabled);
    assert.match(f.mount.textContent, /16 of 17 sessions in this snapshot/);

    const filter = f.find("input");
    assert.equal(filter.autocomplete, "off");
    filter.value = "SES_ROW_15";
    filter.emit("input");
    assert.match(f.mount.textContent, /1 of 16 sessions match on this page/);
    star(15).emit("click", false);
    assert.equal(star(15).attributes.get("aria-pressed"), "false");
    star(0).emit("click"); // Hidden by the literal page filter.
    assert.equal(star(0).attributes.get("aria-pressed"), "false");
    const firstFavorite = star(15);
    firstFavorite.emit("click");
    assert.equal(firstFavorite.attributes.get("aria-pressed"), "true");
    favoritesOnly().checked = true;
    favoritesOnly().emit("change");
    f.click("Older sessions", false);
    assert.equal(requests.length, 4);
    f.click("Older sessions");
    await complete(2);
    assert.equal(f.find("input").value, "");
    favoritesOnly().checked = true;
    favoritesOnly().emit("change");
    assert.match(f.mount.textContent, /0 of 1 sessions match on this page/);
    favoritesOnly().checked = false;
    favoritesOnly().emit("change");
    star(16).emit("click");
    assert.equal(requests.length, 6);
    assert.deepEqual(dataRows(f.mount), [
      ["Fixture 16", "ses_row_16", "Child", "Archived", "ses_row_0", "Favorited"],
    ]);
    assert.ok(f.find("button", "Older sessions").disabled);
    f.click("Newer sessions");
    await complete(3);
    firstFavorite.emit("click"); // Detached page cannot change document favorites.
    assert.equal(star(15).attributes.get("aria-pressed"), "true");
    assert.equal(star(0).attributes.get("aria-pressed"), "false");
    favoritesOnly().checked = true;
    favoritesOnly().emit("change");
    star(15).emit("click");
    assert.ok(favoritesOnly().focused);
    assert.match(f.mount.textContent, /0 of 16 sessions match on this page/);
    assert.equal(requests.length, 8);
    f.click("Older sessions");
    await complete(4);
    assert.equal(dataRows(f.mount).length, 0);
    assert.match(f.mount.textContent, /No catalog is available/);
    f.click("Refresh sessions");
    await setImmediate();
    assert.equal(requests.length, 10); // No fallback or reuse after drift.
  } finally {
    view.destroy();
    assert.equal(terminalClosed, true);
    assert.equal(terminalAuthority?.current(), false);
  }
});

test("Session backup keeps only the proved receiver across manager navigation and read revocation", { timeout: 5000 }, async () => {
  for (const proveBeforeLoss of [true, false]) {
    const clock = followClock();
    const f = fixture({ attach: false, window: clock.window });
    const sibling = "d".repeat(32);
    const origin = `http://manager.${sibling}.localhost:40127`;
    const archiveOrigin = `ws://result.${sibling}.localhost:40128`;
    const actionsMount = f.document.createElement("div");
    actionsMount.dataset = { archiveResult: archiveOrigin };
    actionsMount.hidden = true;
    f.app.append(actionsMount);
    for (const mount of [f.mount, actionsMount]) {
      mount.parentNode = f.app;
      mount.isConnected = true;
    }

    const slot = Buffer.alloc(32, 4), seed = Buffer.alloc(32, 17);
    const catalog = Buffer.alloc(32, 21), challenge = Buffer.alloc(32, 22);
    const mac = (key, domain, ...parts) => {
      const signature = createHmac("sha256", key).update(domain);
      for (const part of parts) signature.update(part);
      return signature.digest();
    };
    const enrollmentKey = await webcrypto.subtle.importKey("raw", seed,
      { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const readKey = mac(seed, "oc-box/studio-manager/read-key/v1\0", slot);
    const operationDomain = "oc-box/studio-manager/workspace-operation-";
    const sessionKey = mac(readKey, `${operationDomain}session-backup-key/v1\0`);
    const selection = deferred(), requestButton = deferred(), readLoss = deferred();
    const opened = deferred(), sent = deferred(), completed = deferred();
    const requests = [];
    let resultKey, connections = 0;
    f.document.textChanged = (node, text) => {
      if (text === "Select for backup") selection.resolve(node);
      if (text === "Request: Back up sessions") requestButton.resolve(node);
      if (text === "Workspace snapshot could not be verified.") readLoss.resolve();
      if (/The host verified completion/.test(text)) completed.resolve(node);
    };
    class Socket extends EventTarget {
      static OPEN = 1;
      constructor(url, protocol) {
        super();
        assert.equal(++connections, 1);
        assert.equal(url, `${archiveOrigin}/oc-box/studio/archive-result`);
        assert.equal(protocol, "oc-box.archive-result.v1");
        this.protocol = protocol;
        this.readyState = Socket.OPEN;
        this.sends = 0;
        opened.resolve(this);
      }
      send(data) {
        assert.equal(++this.sends, 1);
        assert.deepEqual(Buffer.from(data),
          mac(resultKey, "oc-box/studio-manager/archive-receiver-prove/v1\0", challenge));
        sent.resolve();
      }
      emit(bytes) {
        this.dispatchEvent(new MessageEvent("message", { data: Uint8Array.from(bytes).buffer }));
      }
      close() { this.readyState = 3; }
    }
    const window = Object.assign(clock.window, {
      document: f.document, isSecureContext: true,
      location: { origin, href: `${origin}/studio` },
      crypto: webcrypto, CryptoKey: enrollmentKey.constructor, atob, btoa, WebSocket: Socket,
      fetch(url, { body, credentials }) {
        assert.equal(credentials, "omit");
        requests.push(url);
        if (url === `${origin}/oc-box/studio/session-backup/propose`) {
          const fields = new URLSearchParams(body);
          const ticket = Buffer.from(fields.get("ticket"), "base64url");
          const word = Buffer.from(fields.get("word"), "base64url");
          assert.deepEqual(Buffer.from(fields.get("catalog"), "base64url"), catalog);
          assert.deepEqual(word, Buffer.concat([Buffer.from("s"), Buffer.alloc(31)]));
          assert.deepEqual(Buffer.from(fields.get("proof"), "base64url"),
            mac(sessionKey, `${operationDomain}propose/v1\0`, ticket, catalog, word));
          resultKey = mac(sessionKey, `${operationDomain}archive-receiver-key/v1\0`, ticket, catalog, word);
          return { status: 204, url, type: "basic", redirected: false,
            headers: new Headers({ "Cache-Control": "no-store" }) };
        }
        const [stage, token] = url.slice(`${origin}/oc-box/studio/read/`.length).split("/");
        assert.ok(url.startsWith(`${origin}/oc-box/studio/read/`));
        if (token === "status") throw new Error("Synthetic read scope loss");
        assert.ok(token === "approval" || token === "sessions");
        const nonce = token === "sessions" ? catalog : Buffer.alloc(32, 20);
        const word = nonce.toString("base64url");
        if (stage === "challenge") return reply(url, word, "text/plain");
        assert.equal(stage, "confirm");
        assert.equal(body, `challenge=${word}&proof=${
          mac(readKey, `oc-box/studio-manager/read-proof/v1\0${token}\0`, nonce).toString("base64url")}`);
        const raw = token === "approval" ? { capabilities: ["sessions", "status"] } : {
          sessions: [{ id: "ses_fixture", title: "Fixture", child: false, archived: false, parent: null }],
          page: 0, total: 1, view: word, sessionBackupReview: word,
        };
        return reply(url, JSON.stringify(raw), "application/json");
      },
    });
    window.top = window;
    const view = await prepareManagerWorkspaceApproval(f.mount, {
      enrollmentKey, slot: slot.toString("base64url"), actionsMount,
    });
    try {
      assert.deepEqual(await view.checkApproval(), ["status", "sessions"]);
      view.show("sessions");
      f.click("Refresh sessions");
      const choose = await selection.promise;
      choose.emit("click");
      const request = await requestButton.promise;
      const resultMount = f.app.children.at(-1);
      assert.ok(resultMount.contains(request));
      const check = resultMount.tree.find(node => node.localName === "button" && node.textContent === "Check status");
      assert.ok(check);
      request.emit("click");
      const socket = await opened.promise;
      if (proveBeforeLoss) {
        socket.emit(challenge);
        await sent.promise;
      }

      view.show("status");
      f.click("Refresh status");
      await readLoss.promise;
      const requestCount = requests.length;
      choose.emit("click");
      request.emit("click");
      check.emit("click");
      if (proveBeforeLoss) {
        assert.equal(socket.readyState, Socket.OPEN);
        socket.emit(Buffer.concat([Buffer.from("s"), mac(resultKey,
          "oc-box/studio-manager/archive-receiver-result/v1\0", challenge, "s")]));
        assert.ok(resultMount.contains(await completed.promise));
      } else {
        socket.emit(challenge); // A challenge after retirement cannot acquire proof.
        assert.match(resultMount.textContent, /delivery was not confirmed/);
      }
      await setImmediate();
      assert.equal(socket.readyState, 3);
      assert.equal(socket.sends, proveBeforeLoss ? 1 : 0);
      assert.equal(connections, 1);
      assert.equal(requests.length, requestCount);
      assert.equal(requests.filter(url => url.includes("/session-backup/")).length, 1);
      assert.equal(resultMount.id, "studio-session-backup-result");
      assert.ok(f.app.contains(resultMount));
      window.dispatchEvent(new Event("pagehide"));
      assert.ok(!f.app.contains(resultMount));
    } finally { view.destroy(); }
  }
});

test("Document Favorites are bounded and clear on expiry, disconnect or lost document", () => {
  for (const loss of ["expiry", "offline", "document"]) {
    const clock = followClock();
    let current = true, retired = 0;
    const favorites = sessionPanel.createSessionFavorites(clock.window, () => current);
    const other = sessionPanel.createSessionFavorites(clock.window, () => current);
    try {
      favorites.show(() => { retired++; });
      for (let i = 0; i < 65; i++) favorites.toggle(`ses_fixture_${i}`);
      assert.equal(favorites.full(), true);
      assert.equal(favorites.has("ses_fixture_63"), true);
      assert.equal(favorites.has("ses_fixture_64"), false);
      assert.equal(other.has("ses_fixture_63"), false);
      if (loss === "expiry") clock.advance(600_000);
      if (loss === "offline") {
        clock.window.navigator.onLine = false;
        clock.window.dispatchEvent(new Event("offline"));
        clock.window.navigator.onLine = true;
      }
      if (loss === "document") current = false;
      assert.equal(favorites.available(), false);
      assert.equal(retired, 1);
      assert.equal(favorites.has("ses_fixture_63"), false);
      favorites.toggle("ses_fixture_63");
      assert.equal(favorites.has("ses_fixture_63"), false);
    } finally {
      favorites.close();
      other.close();
    }
    assert.equal(clock.pending, 0);
  }
});

test("Inspect tree signs one exact displayed row and cancels on observed view loss", { timeout: 3000 }, async () => {
  const chooser = Buffer.alloc(32, 0x45);
  const catalog = Buffer.alloc(32, 0x67);
  const origin = "http://manager.localhost:40001";
  const domain = "oc-box/studio-manager/session-tree-";
  const readKey = await webcrypto.subtle.importKey("raw", chooser,
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const key = createHmac("sha256", chooser).update(`${domain}key/v1\0`).digest();
  for (const loss of [null, "tab", "visibility", "filter", "document"]) {
    const sent = deferred(), wire = deferred();
    const clock = followClock();
    const f = fixture({ attach: false, window: clock.window });
    const word = Buffer.alloc(32);
    word[0] = 105;
    word[1] = 1;
    let request, inspection, calls = 0;
    const window = Object.assign(clock.window, {
      location: { origin }, crypto: webcrypto, atob, btoa,
      fetch(url, options) {
        request = options;
        calls++;
        const proof = createHmac("sha256", key).update(`${domain}inspect/v1\0`)
          .update(catalog).update(word).digest("base64url");
        assert.equal(url, `${origin}/oc-box/studio/session-tree/inspect`);
        assert.equal(options.body,
          `catalog=${catalog.toString("base64url")}&word=${word.toString("base64url")}&proof=${proof}`);
        assert.equal(options.credentials, "omit");
        sent.resolve(url);
        return wire.promise;
      },
    });
    const inspectTree = await sessionPanel.prepareSessionTreeInspection(window, readKey, () => true);
    const row = index => ({
      id: `ses_tree_${index}`, title: `Fixture ${index}`, child: false,
      archived: false, parent: null,
    });
    const nonce = catalog.toString("base64url");
    const view = createManagerReadPanels(f.mount, {
      request: async () => ({
        sessions: [row(0), row(1)], page: 0, total: 2, view: nonce, treeReview: nonce,
      }),
      sessions: sessionPanel,
      sessionTree(...args) {
        inspection = inspectTree(...args);
        return inspection;
      },
    });
    try {
      view.show("sessions");
      f.click("Refresh sessions");
      await setImmediate();
      const buttons = f.mount.tree.filter(node => node.textContent === "Inspect tree" &&
        node.localName === "button");
      assert.equal(buttons.length, 2);
      buttons[1].emit("click", false);
      assert.equal(calls, 0);
      buttons[1].emit("click");
      const url = await sent.promise;
      assert.equal(request.signal.aborted, false);
      if (loss === "tab") view.show("status");
      if (loss === "document") view.destroy();
      if (loss === "visibility") {
        f.document.hidden = true;
        f.document.dispatchEvent(new Event("visibilitychange"));
      }
      if (loss === "filter") {
        const filter = f.find("input");
        filter.value = "Fixture 0";
        filter.emit("input");
      }
      assert.equal(request.signal.aborted, loss !== null);
      const tag = createHmac("sha256", key).update(`${domain}result/v1\0`).update("s")
        .update(catalog).update(word).digest("base64url");
      const status = reply(url, `s${tag}`, "text/plain");
      status.headers.set("x-content-type-options", "nosniff");
      wire.resolve(status);
      if (loss === null) assert.equal(await inspection, "s");
      else await assert.rejects(inspection, TypeError);
      assert.equal(f.mount.textContent.includes("The read-only tree was shown on the host."), loss === null);
      assert.equal(calls, 1);
    } finally { view.destroy(); }
  }
});

test("mounting, panel navigation and synthetic clicks do not query or touch sibling UI", () => {
  const f = fixture();
  assert.deepEqual(f.mount.children, []);
  for (const kind of ["status", "logs", "storage", "status", null, "storage"]) f.view.show(kind);
  assert.match(f.mount.textContent, /No snapshot requested/);
  f.click("Refresh storage", false);
  f.click("Measure usage", false);
  assert.deepEqual(f.calls, []);
  assert.deepEqual(f.app.children, [f.otherControl, f.mount]);
  assert.equal(f.otherControl.textContent, "Existing controls");
  assert.ok(f.mount.tree.some(node => node.className === "workspace-manager-card"));
  assert.ok(f.mount.tree.some(node => node.className === "workspace-manager-toolbar"));
  assert.throws(() => f.view.show("measure"), TypeError);
  assert.throws(() => createManagerReadPanels(f.mount, { request() {} }), TypeError);
  f.view.destroy();
  f.view.show("status");
  assert.deepEqual(f.mount.children, []);
  assert.throws(() => createManagerReadPanels(f.mount, { request() {} }), TypeError);
  assert.deepEqual(f.calls, []);
});

test("Status exposes the actual sample and distinguishes unknown from observed zero", async () => {
  const f = fixture();
  f.view.show("status");
  f.click("Refresh status");
  assert.deepEqual(f.calls[0].query, { kind: "status" });
  assert.ok(Object.isFrozen(f.calls[0].query));
  assert.ok(f.find("button", "Refresh status").disabled);
  f.click("Refresh status");
  assert.equal(f.calls.length, 1);
  await f.respond(status);
  const reading = lookup(f.mount);
  assert.equal(reading["Sampled (UTC)"], "2026-03-19 13:02:54.001002 UTC");
  assert.equal(reading["Container state"], "Running");
  assert.equal(reading["Container health"], "Unknown");
  assert.equal(reading["Incomplete restore"], "No");
  assert.equal(reading["Uptime"], "0 s");
  assert.equal(reading["Exit code"], "Unknown");
  assert.equal(reading["Restarts"], "0");
  assert.equal(reading["CPU (100% = one core)"], "128.25%");
  assert.equal(reading["Memory used"], "0 B");
  assert.equal(reading["Memory limit"], "Unknown");
  assert.equal(reading["CPU quota"], "0 (no reported limit)");
  assert.equal(reading["Process limit"], "64");
  assert.equal(f.find("table").className, "workspace-manager-table");
  assert.equal(f.find("th").scope, "col");
  assert.equal(f.find("th", "Container state").scope, "row");
  assert.equal(f.find("button", "Refresh status").disabled, false);
});

test("Storage inventory and an explicitly requested measurement are separate bounded reads", async () => {
  const f = fixture();
  f.view.show("storage");
  f.click("Refresh storage");
  f.click("Measure usage");
  assert.deepEqual(f.calls.map(x => x.query), [{ kind: "storage" }]);
  await f.respond(storage);
  assert.equal(lookup(f.mount)["Project size"], "Unknown");
  assert.equal(lookup(f.mount)["Private home"], "Present");
  f.click("Measure usage");
  assert.deepEqual(f.calls[1].query, { kind: "measure" });
  assert.match(f.mount.textContent, /Measuring workspace usage/);
  assert.equal(dataRows(f.mount).length, 0);
  await f.respond({ ...storage, rootfs_bytes: 256, project_bytes: 0 });
  assert.equal(lookup(f.mount)["Root filesystem (may include shared layers)"], "256 B");
  assert.equal(lookup(f.mount)["Project size"], "0 B");
  assert.equal(lookup(f.mount)["Private home size"], "Unknown");
  f.click("Refresh storage");
  await f.respond({ ...storage, project_status: "marker mismatch", project_bytes: 4096 });
  assert.match(f.mount.textContent, /Workspace snapshot could not be verified/);
  assert.equal(dataRows(f.mount).length, 0);
  f.click("Measure usage");
  await f.reject(new Error("private diagnostic"));
  assert.match(f.mount.textContent, /Storage measurement could not be verified/);
  assert.doesNotMatch(f.mount.textContent, /private diagnostic/);
  assert.equal(f.calls.length, 4); // No fallback read or retry.
});

test("Factory failure lines are shown, and only with their own words", async () => {
  const f = fixture();
  f.view.show("logs");
  const shown = ["factory.failed step=server-start cause=SIGABRT", "factory.failed step=walk cause=ENOENT"];
  f.click("Refresh logs");
  await f.respond(logs(shown.map(message => row(message, "error"))));
  assert.deepEqual(dataRows(f.mount).map(x => x[2]), shown);
  for (const message of [
    "factory.failed step=server-start cause=secret",
    "factory.failed step=/etc/passwd cause=ENOENT",
    "history.pass step=walk",
  ]) {
    f.click("Refresh logs");
    await f.respond(logs([row(message, "error")]));
    assert.equal(dataRows(f.mount).length, 0, message);
  }
});

test("Logs use only the closed source and severity contract and render bounded literal rows", async () => {
  const f = fixture();
  f.view.show("logs");
  const filter = f.find("input");
  assert.equal(filter.type, "search");
  assert.equal(filter.maxLength, 128);
  assert.equal(filter.autocomplete, "off");
  f.click("Refresh logs");
  assert.deepEqual(f.calls[0].query, { kind: "logs", source: "activity", level: "debug" });
  await f.respond(logs(activity));
  assert.deepEqual(dataRows(f.mount), [
    ["2026-03-19 13:02:55.004 UTC", "debug", activity[0].message],
    ["2026-03-19 13:02:55.004 UTC", "warn", activity[1].message],
  ]);
  assert.match(f.mount.textContent, /2 of 2 retained entries shown/);
  filter.value = "HISTORY.PASS";
  filter.emit("input");
  assert.deepEqual(dataRows(f.mount).map(x => x[2]), [activity[0].message]);
  filter.value = "history.*";
  filter.emit("input");
  assert.match(f.mount.textContent, /No messages match the filter/);
  assert.equal(dataRows(f.mount).length, 0);
  filter.value = activity[0].message.slice(0, 128) + "not-present";
  filter.emit("input");
  assert.deepEqual(dataRows(f.mount).map(x => x[2]), [activity[0].message]);
  f.click("Clear filter");
  assert.equal(filter.value, "");
  assert.ok(filter.focused);
  f.select("Log source", "preparation");
  f.select("Minimum severity", "error");
  assert.equal(dataRows(f.mount).length, 0);
  assert.equal(f.calls.length, 1);
  f.click("Refresh logs");
  assert.deepEqual(f.calls[1].query, { kind: "logs", source: "preparation", level: "error" });
  await f.respond(logs([], "preparation", "error"));
  assert.match(f.mount.textContent, /No entries at this severity, or the selected source is unavailable/);
  assert.equal(dataRows(f.mount).length, 0);
  f.select("Log source", "journald");
  f.click("Refresh logs");
  assert.equal(f.calls.length, 2);
  assert.match(f.mount.textContent, /Choose an available log source and severity/);
});

test("Malformed or out-of-scope projections fail closed without printing errors or raw fields", async () => {
  const f = fixture();
  f.view.show("status");
  let getterRead = false;
  const trap = Object.defineProperty({ ...status }, "state", {
    enumerable: true, get() { getterRead = true; return status.state; },
  });
  for (const bad of [trap, null, { ...status, path: "/private/path" },
    { ...status, state: "<img>" }, { ...status, state: "stopped" },
    { ...status, sampled_at: "2026-02-30T00:00:00+00:00" },
    { ...status, metrics: { ...status.metrics, pids: 1.5 } },
    { ...status, metrics: { ...status.metrics, cpu_percent: Infinity } }]) {
    f.click("Refresh status");
    await f.respond(bad);
    assert.match(f.mount.textContent, /Snapshot could not be verified/i);
    assert.doesNotMatch(f.mount.textContent, /private\/path|<img>/);
    assert.equal(dataRows(f.mount).length, 0);
  }
  assert.equal(getterRead, false);
  f.view.show("logs");
  for (const bad of [
    logs([activity[0]], "preparation"),
    logs([activity[0]], "activity", "warn"),
    logs([row("<img src=secret>")]),
    logs([row("lifecycle.notice workspace=" + "a".repeat(32))]),
    logs([row("lifecycle.notice stage=raw-private-diagnostic")]),
    logs([row("preparation.started command=web stage=baseline-tools")]),
    logs([{ ...activity[0], timestamp: `${timestamp}\n` }]),
    logs([row("history.pass metric=" + "a".repeat(1024))]),
    logs(Array(1)), logs(Array(101).fill(activity[0])),
    logs([activity[0]], "activity", "debug", true),
  ]) {
    f.click("Refresh logs");
    await f.respond(bad);
    assert.match(f.mount.textContent, /Snapshot could not be verified/i);
    assert.equal(dataRows(f.mount).length, 0);
  }
  f.select("Minimum severity", "error");
  f.click("Refresh logs");
  await f.respond(logs([activity[0]], "activity", "error"));
  assert.match(f.mount.textContent, /Snapshot could not be verified/i);
  const retained = Array.from({ length: 100 }, (_, i) => row(`history.pass duration_ms=${i}`, "error"));
  f.click("Refresh logs");
  await f.respond(logs(retained, "activity", "error", true));
  assert.equal(dataRows(f.mount).length, 100);
  assert.deepEqual(dataRows(f.mount).map(x => x[2]), retained.map(x => x.message));
  assert.match(f.mount.textContent, /Earlier matching entries are not shown/);
});

test("Panel and source changes abort and discard an old result even if the adapter ignores abort", async () => {
  const f = fixture();
  f.view.show("status");
  const oldRefresh = f.find("button", "Refresh status");
  f.click("Refresh status");
  f.view.show("logs");
  assert.ok(f.calls[0].signal.aborted);
  assert.ok(f.find("button", "Refresh logs").disabled);
  oldRefresh.emit("click");
  f.click("Refresh logs");
  assert.equal(f.calls.length, 1);
  await f.respond(status);
  assert.equal(dataRows(f.mount).length, 0);
  assert.equal(f.find("button", "Refresh logs").disabled, false);
  f.click("Refresh logs");
  f.select("Log source", "preparation");
  f.select("Log source", "activity");
  assert.ok(f.calls[1].signal.aborted);
  await f.respond(logs(activity));
  assert.equal(dataRows(f.mount).length, 0);
  assert.match(f.mount.textContent, /Log selection changed/);
  f.click("Refresh logs");
  f.select("Minimum severity", "warn", false);
  await f.respond(logs(activity)); // Signal did not abort, but the query no longer matches.
  assert.equal(dataRows(f.mount).length, 0);
  f.click("Refresh logs");
  await f.respond(logs([activity[1]], "activity", "warn"));
  assert.equal(dataRows(f.mount).length, 1);
});

test("Cancel and destroy abort only the pending browser request and never paint its late result", async () => {
  const f = fixture();
  f.view.show("storage");
  f.click("Measure usage");
  f.click("Cancel request");
  assert.ok(f.calls[0].signal.aborted);
  assert.match(f.mount.textContent, /Request cancelled in this view/);
  await f.respond(storage);
  assert.equal(dataRows(f.mount).length, 0);
  f.click("Refresh storage");
  f.view.destroy();
  assert.ok(f.calls[1].signal.aborted);
  await f.reject(new Error("private diagnostic after teardown"));
  assert.deepEqual(f.mount.children, []);
});

import assert from "node:assert/strict";
import test from "node:test";
import {
  NEW_CHAT_DRAFT_ID,
  createLiveComposerView,
  createLiveTranscriptView,
  mountLiveFilePreview,
  mountLiveStudioPanels,
  mountLiveStudioShell,
  mountSessionSidebar,
  parsePreviewableFileRef,
  renderMarkdown,
} from "../src/oc_box/web_manager_live_panels.mjs";
import {
  BUILTIN_COMMANDS,
  mountLiveSlashCommands,
  parseSlashInput,
  rankSlashCommands,
} from "../src/oc_box/web_manager_slash.mjs";

class FakeText {
  constructor(data) { this.nodeType = 3; this.data = String(data); }
  get textContent() { return this.data; }
}

class FakeClassList {
  constructor(el) { this._el = el; this._set = new Set(); }
  _sync() { this._el._className = Array.from(this._set).join(" "); }
  _from(val) {
    this._set = new Set(String(val || "").split(/\s+/).filter(Boolean));
  }
  add(...names) { for (const n of names) if (n) this._set.add(n); this._sync(); }
  remove(...names) { for (const n of names) this._set.delete(n); this._sync(); }
  contains(n) { return this._set.has(n); }
  toggle(n, force) {
    const want = force === undefined ? !this._set.has(n) : Boolean(force);
    if (want) this._set.add(n); else this._set.delete(n);
    this._sync();
    return want;
  }
}

class FakeElement {
  constructor(ownerDocument, tag) {
    this.ownerDocument = ownerDocument;
    this.localName = tag;
    this.tagName = tag.toUpperCase();
    this._className = "";
    this.classList = new FakeClassList(this);
    this.id = "";
    this.children = [];
    this.parentNode = null;
    this.attrs = new Map();
    this.dataset = {};
    this.hidden = false;
    this.disabled = false;
    this.value = "";
    this.checked = false;
    this.type = "";
    this.title = "";
    this.placeholder = "";
    this.autocomplete = "";
    this.tabIndex = -1;
    this.isConnected = true;
    this.focused = false;
    this.clientHeight = 700;
    this._text = "";
    this._listeners = new Map();
    const styleProps = new Map();
    this.style = {
      setProperty(k, v) { styleProps.set(k, String(v)); },
      getPropertyValue(k) { return styleProps.get(k) || ""; },
      removeProperty(k) { styleProps.delete(k); },
      _map: styleProps,
    };
  }
  get className() { return this._className; }
  set className(v) { this._className = String(v || ""); this.classList._from(this._className); }
  get firstChild() { return this.children[0] ?? null; }
  get nextSibling() {
    if (!this.parentNode) return null;
    const idx = this.parentNode.children.indexOf(this);
    return idx >= 0 ? (this.parentNode.children[idx + 1] ?? null) : null;
  }
  setAttribute(k, v) { this.attrs.set(k, String(v)); }
  getAttribute(k) { return this.attrs.get(k) ?? null; }
  removeAttribute(k) { this.attrs.delete(k); }
  closest() { return null; }
  focus() { this.focused = true; }
  setSelectionRange() {}
  getBoundingClientRect() { return { left: 0, top: 0, right: 1200, bottom: 700, width: 1200, height: 140 }; }
  addEventListener(type, fn) {
    if (!this._listeners.has(type)) this._listeners.set(type, []);
    this._listeners.get(type).push(fn);
  }
  removeEventListener(type, fn) {
    const arr = this._listeners.get(type);
    if (!arr) return;
    const i = arr.indexOf(fn);
    if (i >= 0) arr.splice(i, 1);
  }
  dispatch(type, extra = {}) {
    const ev = {
      type,
      isTrusted: true,
      button: 0,
      buttons: 1,
      preventDefault() {},
      stopPropagation() {},
      ...extra,
    };
    for (const fn of [...(this._listeners.get(type) || [])]) fn(ev);
    return ev;
  }
  append(...nodes) {
    for (const n of nodes) {
      const child = typeof n === "string" ? new FakeText(n) : n;
      child.parentNode?.removeChild(child);
      if (child instanceof FakeElement) child.parentNode = this;
      this.children.push(child);
    }
  }
  insertBefore(node, ref) {
    if (node === ref) return node;
    node.parentNode?.removeChild(node);
    if (node instanceof FakeElement) node.parentNode = this;
    const idx = ref ? this.children.indexOf(ref) : -1;
    if (idx < 0) this.children.push(node);
    else this.children.splice(idx, 0, node);
    return node;
  }
  replaceChildren(...nodes) {
    for (const child of [...this.children]) this.removeChild(child);
    this._text = "";
    this.append(...nodes);
  }
  removeChild(node) {
    const index = this.children.indexOf(node);
    if (index < 0) throw new Error("Node is not a child");
    this.children.splice(index, 1);
    node.parentNode = null;
  }
  contains(node) { return node === this || this.children.some(child => child.contains?.(node)); }
  hasChildNodes() { return this.children.length > 0 || this._text.length > 0; }
  set textContent(v) { this.children = []; this._text = String(v); }
  get textContent() { return this._text + this.children.map(c => c.textContent).join(""); }
  findAll(pred) {
    const out = [];
    const walk = n => {
      if (n instanceof FakeElement) {
        if (pred(n)) out.push(n);
        for (const c of n.children) walk(c);
      }
    };
    walk(this);
    return out;
  }
  querySelectorAll(sel) {
    if (sel === "button.studio-rail-item") {
      return this.findAll(n => n.localName === "button" && n.classList.contains("studio-rail-item"));
    }
    if (sel.startsWith(".")) {
      const cls = sel.slice(1);
      return this.findAll(n => n.classList.contains(cls));
    }
    return [];
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] ?? null; }
}

function fakeDocument() {
  const docListeners = new Map();
  const winListeners = new Map();
  const doc = {
    hidden: false,
    documentElement: null,
    defaultView: {
      addEventListener(t, fn) {
        if (!winListeners.has(t)) winListeners.set(t, []);
        winListeners.get(t).push(fn);
      },
      removeEventListener(t, fn) {
        const arr = winListeners.get(t);
        if (!arr) return;
        const i = arr.indexOf(fn);
        if (i >= 0) arr.splice(i, 1);
      },
      getComputedStyle(el) {
        return { getPropertyValue: k => el.style.getPropertyValue(k) };
      },
    },
    createElement(tag) { return new FakeElement(doc, tag); },
    createElementNS(_ns, tag) { return new FakeElement(doc, tag); },
    createTextNode(text) { return new FakeText(text); },
    addEventListener(t, fn) {
      if (!docListeners.has(t)) docListeners.set(t, []);
      docListeners.get(t).push(fn);
    },
    dispatch(t) { for (const fn of docListeners.get(t) ?? []) fn(); },
    querySelectorAll() { return []; },
    getElementById(id) { return doc._byId.get(id) ?? null; },
    _byId: new Map(),
  };
  doc.documentElement = new FakeElement(doc, "html");
  return doc;
}

test("Sessions rail: + new chat draft, × close tab with TUI RPC sync, and active+background blink/unread", async () => {
  const doc = fakeDocument();
  const mainEl = doc.createElement("main");
  const status = doc.createElement("div");
  const tabs = doc.createElement("nav");
  const chatChoice = doc.createElement("div");
  const refresh = doc.createElement("button");
  mainEl.append(chatChoice, tabs, status);

  let currentSession = "ses_hist";
  let draftOpened = 0;
  const switched = [];
  const liveCalls = [];
  let pollPayload = {
    workspace: "orbit-web",
    active: "ses_hist",
    tuiStatus: "valid",
    tuiTabs: [
      { id: "ses_tab1", title: "Alpha", archived: false, inTabs: true, updated: 100, running: false, lastAssistant: "msg_a1" },
      { id: "ses_tab2", title: "Beta", archived: false, inTabs: true, updated: 100, running: false, lastAssistant: "msg_b1" },
    ],
    history: [
      { id: "ses_tab1", title: "Alpha", archived: false, inTabs: true, updated: 100, running: false, lastAssistant: "msg_a1" },
      { id: "ses_tab2", title: "Beta", archived: false, inTabs: true, updated: 100, running: false, lastAssistant: "msg_b1" },
      { id: "ses_hist", title: "Gamma", archived: false, inTabs: false, updated: 50, running: false, lastAssistant: "" },
    ],
  };

  let isAlive = true;
  const ac = new AbortController();
  const shell = mountLiveStudioShell({
    document: doc,
    mainEl,
    status,
    tabs,
    chatChoice,
    refresh,
    alive: () => isAlive,
    runLive: async (kind, body) => {
      liveCalls.push({ kind, body });
      if (kind === 5) return structuredClone(pollPayload);
      return { ok: true, tuiSynced: true };
    },
    listenerOptions: { signal: ac.signal },
    getSessionId: () => currentSession,
    switchSession: async (id, title) => {
      currentSession = id;
      switched.push({ id, title });
      shell.syncRailActive(id, title);
    },
    openNewChatDraft: () => {
      draftOpened += 1;
      currentSession = NEW_CHAT_DRAFT_ID;
      shell.syncRailActive(NEW_CHAT_DRAFT_ID, "New chat");
    },
  });

  try {
    assert.deepEqual(chatChoice.children.filter(node => node.localName === "button").map(node => node.textContent),
      ["Sessions", "Sidebar", "Inspector"]);

    // Poll 1: baseline load — no false blink or unread!
    await shell.refreshRail({ wait: false });
    const railItems1 = mainEl.findAll(n => n.localName === "button" && n.classList.contains("studio-rail-item"));
    assert.equal(railItems1.length, 3);
    assert.ok(!railItems1.some(b => b.classList.contains("is-blink") || b.classList.contains("is-unread")));
    const openSessions = () => mainEl.findAll(n =>
      n.classList.contains("studio-rail-row") && n.classList.contains("is-closable")
    ).map(n => n.children[0].dataset.sessionId);
    assert.deepEqual(openSessions(), ["ses_tab1", "ses_tab2"],
      "A remembered Studio conversation does not add a third verified TUI tab");
    const selectedHistory = railItems1.find(b => b.dataset.sessionId === "ses_hist");
    assert.equal(selectedHistory.getAttribute("aria-current"), "true");
    assert.ok(selectedHistory.parentNode.parentNode.classList.contains("studio-rail-history-list"));
    assert.deepEqual(switched, []);
    const historyDisclosure = mainEl.findAll(n => n.classList.contains("studio-rail-history"))[0];
    assert.equal(historyDisclosure.open, false, "History starts closed even when its conversation is selected");
    historyDisclosure.open = true;
    historyDisclosure.dispatch("toggle");
    await shell.refreshRail();
    assert.equal(historyDisclosure.open, true, "A refresh preserves a manually opened history");
    historyDisclosure.open = false;
    historyDisclosure.dispatch("toggle");
    const historySearch = mainEl.findAll(n => n.id === "studio-rail-search")[0];
    historySearch.value = "Gamma";
    historySearch.dispatch("input");
    assert.equal(historyDisclosure.open, true, "Search reveals matching history");
    historySearch.value = "";
    historySearch.dispatch("input");
    assert.equal(historyDisclosure.open, false, "Clearing search restores the collapsed state");

    pollPayload.tuiStatus = "saved";
    await shell.refreshRail();
    assert.deepEqual(openSessions(), ["ses_hist", "ses_tab1", "ses_tab2"]);
    pollPayload.tuiStatus = "valid";
    await shell.refreshRail();
    assert.deepEqual(openSessions(), ["ses_tab1", "ses_tab2"]);
    assert.equal(historyDisclosure.open, false, "A live refresh keeps manually closed history collapsed");
    assert.equal(currentSession, "ses_hist");
    assert.deepEqual(switched, []);

    currentSession = "ses_tab1";
    shell.syncRailActive("ses_tab1", "Alpha");

    // Poll 2: BOTH active ses_tab1 and background ses_tab2 are running ->
    // ONLY background ses_tab2 blinks + gets unread dot; active ses_tab1 stays calm!
    pollPayload.tuiTabs[0].running = true;
    pollPayload.tuiTabs[1].running = true;
    await shell.refreshRail({ wait: false });
    const alpha2 = mainEl.findAll(n => n.dataset?.sessionId === "ses_tab1")[0];
    const beta2 = mainEl.findAll(n => n.dataset?.sessionId === "ses_tab2")[0];
    assert.ok(!alpha2.classList.contains("is-talking"));
    assert.ok(!alpha2.classList.contains("is-blink"));
    assert.ok(!alpha2.classList.contains("is-unread"));
    assert.ok(beta2.classList.contains("is-talking"));
    assert.ok(beta2.classList.contains("is-blink"));
    assert.ok(beta2.classList.contains("is-unread"));

    // Active session ses_tab1 via notifyAssistantTalked must NOT blink either!
    shell.notifyAssistantTalked("ses_tab1");
    assert.ok(!alpha2.classList.contains("is-blink"));
    assert.ok(!alpha2.classList.contains("is-unread"));

    // 1-click highlight: syncRailActive("ses_tab2") highlights ses_tab2 immediately
    // BEFORE currentSession changes, and updates existing button DOM nodes in-place!
    shell.syncRailActive("ses_tab2", "Beta");
    const betaAfterSync = mainEl.findAll(n => n.dataset?.sessionId === "ses_tab2")[0];
    assert.strictEqual(betaAfterSync, beta2, "In-place update must preserve clicked button DOM node");
    assert.equal(betaAfterSync.getAttribute("aria-current"), "true");
    assert.equal(alpha2.getAttribute("aria-current"), "false");
    assert.ok(!betaAfterSync.classList.contains("is-blink"));
    assert.ok(!betaAfterSync.classList.contains("is-unread"));

    // Independent rail replies may arrive while the switch is still awaiting confirmation.
    pollPayload.tuiTabs[0].title = "Alpha renamed";
    pollPayload.tuiTabs.reverse();
    await shell.refreshRail();
    await shell.refreshRail();
    const reordered = mainEl.findAll(n => n.localName === "button" && n.classList.contains("studio-rail-item"));
    assert.deepEqual(reordered.slice(0, 2), [beta2, alpha2]);
    assert.equal(beta2.getAttribute("aria-current"), "true");
    assert.equal(alpha2.getAttribute("aria-current"), "false");
    assert.match(alpha2.textContent, /Alpha renamed/);
    assert.equal(currentSession, "ses_tab1");
    shell.syncRailActive("ses_tab1", "Alpha renamed");
    assert.equal(alpha2.getAttribute("aria-current"), "true");
    pollPayload.tuiTabs.reverse();

    // Disabling session blink immediately suppresses background blink classes
    shell.setSessionBlink(false);
    shell.syncRailActive("ses_tab1", "Alpha");
    assert.ok(!beta2.classList.contains("is-talking"));
    assert.ok(!beta2.classList.contains("is-blink"));
    shell.setSessionBlink(true);

    // Clicking + button opens draft (or calls createNewSession when wired)
    const plusBtn = mainEl.findAll(n => n.id === "studio-rail-new-chat")[0];
    assert.ok(plusBtn);
    plusBtn.dispatch("click");
    assert.equal(draftOpened, 1);
    assert.equal(currentSession, NEW_CHAT_DRAFT_ID);
    assert.equal(mainEl.findAll(n => n.dataset?.sessionId === NEW_CHAT_DRAFT_ID).length, 1);

    // A missing/unavailable TUI must not present local tab changes as synced.
    const footerEl = mainEl.findAll(n => n.classList.contains("studio-rail-footer"))[0];
    assert.ok(footerEl);
    pollPayload.tuiStatus = "unavailable";
    await shell.refreshRail();
    shell.reportTuiSync(false);
    assert.ok(footerEl.textContent.includes("not confirmed by the TUI"));
    shell.reportTuiSync(true);
    assert.ok(!footerEl.textContent.includes("not confirmed by the TUI"));

    // Switch back to ses_tab1, then close ses_tab1 via its × button -> sends kind=14 close_tab & switches to ses_tab2
    shell.syncRailActive("ses_tab1", "Alpha");
    currentSession = "ses_tab1";
    await shell.refreshRail({ wait: false });
    const closeBtns = mainEl.findAll(n => n.localName === "button" && n.classList.contains("studio-rail-close"));
    assert.equal(closeBtns.length, 2);
    shell.syncRailActive("ses_tab2", "Beta");
    closeBtns[0].dispatch("click");
    assert.equal(currentSession, "ses_tab2");
    assert.ok(liveCalls.some(c => c.kind === 14 && JSON.parse(c.body).action === "close_tab" && JSON.parse(c.body).sessionID === "ses_tab1"));
  } finally {
    isAlive = false;
    ac.abort();
  }
});

function mountStatusFixture(t, runLive) {
  const doc = fakeDocument();
  doc.defaultView.matchMedia = () => ({ matches: true, addEventListener() {} });
  const mainEl = doc.createElement("main");
  mainEl.dataset.rightPane = "inspector";
  const status = doc.createElement("div");
  mainEl.append(status);
  const ac = new AbortController();
  t.after(() => ac.abort());
  const timers = new Map();
  let now = 0;
  let id = 0;
  t.mock.method(performance, "now", () => now);
  t.mock.method(globalThis, "setTimeout", (fn, delay) => {
    timers.set(++id, { fn, due: now + delay });
    return id;
  });
  t.mock.method(globalThis, "clearTimeout", handle => timers.delete(handle));
  function advance(time) {
    now = time;
    for (const [handle, timer] of timers) {
      if (timer.due > now) continue;
      timers.delete(handle);
      timer.fn();
    }
  }
  const handle = mountLiveStudioPanels({
    document: doc, mainEl, status, alive: () => !ac.signal.aborted, listenerOptions: { signal: ac.signal },
    runLive(kind, ...args) {
      if (kind === 8) return { dashboard: { auto_refresh: true, refresh_interval: 1 } };
      return runLive(kind, ...args);
    },
  });
  const find = predicate => mainEl.findAll(predicate)[0];
  const toggle = () => find(node => node.localName === "button" && ["Pause", "Resume"].includes(node.textContent));
  function stepper(cardId) {
    const card = find(node => node.dataset.cardId === cardId);
    const [minus, value, plus, apply] = card.querySelector(".studio-stepper").children;
    return { card, minus, value, plus, apply };
  }
  return { doc, mainEl, timers, advance, now: () => now, handle, find, toggle, stepper };
}

test("Status keeps sample start cadence, local limits and late paused or hidden replies separate", async t => {
  const starts = [];
  let resolveSample;
  const { doc, mainEl, timers, advance, now, handle, find, toggle } = mountStatusFixture(t, kind => {
    assert.equal(kind, 6);
    starts.push(now());
    return new Promise(resolve => { resolveSample = resolve; });
  });
  async function finish(time, second, cpu) {
    advance(time);
    resolveSample({
      sampled_at: `2026-01-01T00:00:0${second}+00:00`,
      workspace: { metrics: { cpu_percent: cpu }, effective_limits: { cpu_cores: 2 } },
    });
    await Promise.resolve();
  }
  await handle.hydrateDashboardPrefs();
  handle("status");
  advance(120);
  await finish(520, 1, 25);
  assert.equal([...timers.values()][0].due, 1120);
  const plus = find(node => node.textContent === "+ 0.5");
  const chart = find(node => node.localName === "polyline");
  assert.equal(chart.getAttribute("points"), null);
  plus.dispatch("click");
  assert.equal(chart.getAttribute("points"), null);
  assert.match(mainEl.textContent, /2\.5 cores \*/);

  advance(1120);
  await finish(2620, 2, 50);
  assert.deepEqual(starts, [120, 1120]);
  assert.equal([...timers.values()][0].due, 3120, "skip the deadline passed by the slow read");
  assert.equal(find(node => node.textContent === "+ 0.5"), plus);
  assert.equal(find(node => node.localName === "polyline"), chart);
  assert.equal(chart.getAttribute("points").split(" ").length, 2);

  advance(3120);
  toggle().dispatch("click");
  await finish(3200, 3, 75);
  assert.equal(timers.size, 0);
  assert.match(mainEl.textContent, /00:00:02 UTC/);
  toggle().dispatch("click");
  advance(3250);
  doc.hidden = true;
  doc.dispatch("visibilitychange");
  doc.hidden = false;
  doc.dispatch("visibilitychange");
  assert.equal(timers.size, 0, "showing the tab never overlaps a held read");
  await finish(3300, 4, 90);
  assert.match(mainEl.textContent, /00:00:02 UTC/);
  assert.equal(chart.getAttribute("points").split(" ").length, 2);
  assert.equal([...timers.values()][0].due, 3450);

  mainEl.dataset.rightPane = "sidebar";
  handle.syncVisibility();
  advance(3450);
  assert.deepEqual(starts, [120, 1120, 3120, 3250]);
  assert.equal(timers.size, 0, "Status does not poll behind the right-docked Sidebar");
});

test("Status keeps relative CPU and RAM steps inside their bounds and can cancel clamped PIDs edits", async t => {
  const GiB = 1024 ** 3;
  const maxPids = 2 ** 20;
  const lower = { cpu_cores: 0.12345, memory_bytes: GiB / 2, pids: 32 };
  const upper = { cpu_cores: 1023.75, memory_bytes: 1024 * GiB - 8192, pids: maxPids + 10_000 };
  let limits = lower;
  const { advance, handle, stepper } = mountStatusFixture(t, kind => {
    assert.equal(kind, 6, "staging and cancelling never send mutations");
    return { workspace: { effective_limits: limits } };
  });
  await handle.hydrateDashboardPrefs();
  handle("status");
  advance(120);
  await Promise.resolve();
  const cpu = stepper("ws-cpu");
  const ram = stepper("ws-mem");
  const pids = stepper("ws-limits");
  assert.equal(pids.minus.getAttribute("aria-label"), "Decrease PIDs limit by 512 PIDs");

  function stageAndCancel(control, direction, expectedLimit) {
    const opposite = direction === "plus" ? "minus" : "plus";
    const base = control.value.textContent;
    assert.equal(control[direction].disabled, false);
    control[direction].dispatch("click");
    assert.equal(control.value.textContent, expectedLimit);
    assert.equal(control.apply.disabled, false);
    assert.equal(control[opposite].disabled, false, "can cancel back to the existing limit");
    control[opposite].dispatch("click");
    assert.equal(control.value.textContent, base);
    assert.equal(control.apply.disabled, true);
  }

  for (const control of [cpu, ram, pids]) assert.ok(control.minus.disabled);
  stageAndCancel(cpu, "plus", "0.62345 cores *");
  stageAndCancel(ram, "plus", "1.50 GiB *");
  stageAndCancel(pids, "plus", "544 *");

  limits = upper;
  advance(1120);
  await Promise.resolve();
  for (const control of [cpu, ram, pids]) assert.ok(control.plus.disabled);
  stageAndCancel(cpu, "minus", "1023.25 cores *");
  stageAndCancel(ram, "minus", "1023.0 GiB *");
  stageAndCancel(pids, "minus", `${maxPids} *`);

  limits = { cpu_cores: 0.75, memory_bytes: GiB + 8192, pids: 300 };
  advance(2120);
  await Promise.resolve();
  assert.equal(cpu.minus.disabled, true, "do not clamp a fractional CPU step to the minimum");
  assert.equal(ram.minus.disabled, true, "do not clamp a fractional RAM step to the minimum");
  stageAndCancel(pids, "minus", "64 *");
});

test("Status shows exact verified live limits with a busy or paused sampler and preserves other drafts", async t => {
  const GiB = 1024 ** 3;
  const original = { cpu_cores: 2.12345, memory_bytes: 2 * GiB + 8192, pids: 700 };
  const writes = [];
  let resolveSample;
  let resolveApply;
  const { advance, handle, toggle, stepper, find, timers } = mountStatusFixture(t, (kind, body, options) => {
    if (kind === 6) return new Promise(resolve => { resolveSample = resolve; });
    assert.equal(kind, 7);
    assert.deepEqual(options, { priority: true });
    writes.push(JSON.parse(body));
    return new Promise(resolve => { resolveApply = resolve; });
  });
  function sample(second, effective_limits = original) {
    return {
      sampled_at: `2026-01-01T00:00:0${second}+00:00`,
      workspace: { metrics: { cpu_percent: second * 25, memory_bytes: GiB, pids: 120 }, effective_limits },
    };
  }
  await handle.hydrateDashboardPrefs();
  handle("status");
  advance(120);
  resolveSample(sample(1));
  await Promise.resolve();
  advance(1120);
  resolveSample(sample(2));
  await Promise.resolve();
  advance(2120); // Keep a pre-change sample in flight during the apply.

  const cpu = stepper("ws-cpu");
  const ram = stepper("ws-mem");
  const pids = stepper("ws-limits");
  const chart = find(node => node.localName === "polyline");
  const points = chart.getAttribute("points");
  const stamp = find(node => node.classList.contains("studio-live-stamp"));
  const feedback = find(node => node.classList.contains("studio-limit-feedback"));
  cpu.minus.dispatch("click");
  ram.minus.dispatch("click");
  pids.minus.dispatch("click");
  assert.equal(cpu.value.textContent, "1.62345 cores *");
  assert.equal(ram.value.textContent, "1.00 GiB *");
  assert.equal(pids.value.textContent, "188 *");
  assert.deepEqual(writes, []);
  cpu.apply.dispatch("click");
  ram.apply.dispatch("click");
  assert.deepEqual(writes, [{ cpu_cores: 1.62345 }]);
  assert.equal(feedback.textContent, "Applying live container limits…");
  assert.ok([cpu, ram, pids].every(({ minus, plus, apply }) => minus.disabled && plus.disabled && apply.disabled));

  resolveApply({ ok: true, status: null, limits: { cpu_cores: 1.75 } });
  await Promise.resolve();
  assert.equal(cpu.value.textContent, "1.75 cores");
  assert.match(cpu.card.textContent, /Quota: 1\.75 cores/);
  assert.equal(ram.value.textContent, "1.00 GiB *");
  assert.equal(pids.value.textContent, "188 *");
  assert.equal(stamp.textContent, "2026-01-01 00:00:02 UTC");
  assert.equal(chart.getAttribute("points"), points);
  resolveSample(sample(3));
  await Promise.resolve();
  assert.equal(cpu.value.textContent, "1.75 cores", "a sample started before apply cannot replace the receipt");
  assert.equal(stamp.textContent, "2026-01-01 00:00:02 UTC");
  assert.equal(chart.getAttribute("points"), points);
  cpu.plus.dispatch("click");
  assert.equal(cpu.value.textContent, "2.25 cores *", "the next step starts from the verified limit");
  cpu.minus.dispatch("click");

  toggle().dispatch("click");
  ram.apply.dispatch("click");
  assert.deepEqual(writes.at(-1), { memory_bytes: GiB + 8192 });
  resolveApply({ ok: true, status: null, limits: { memory_bytes: 1.5 * GiB } });
  await Promise.resolve();
  assert.equal(ram.value.textContent, "1.50 GiB");
  assert.match(ram.card.textContent, /\/ 1\.50 GiB \(66\.7%\)/);
  assert.equal(pids.value.textContent, "188 *");
  assert.equal(timers.size, 0);

  pids.apply.dispatch("click");
  assert.deepEqual(writes.at(-1), { pids: 188 });
  resolveApply({ ok: false, message: "Live limit update could not be verified.", limits: { pids: 188 } });
  await Promise.resolve();
  assert.equal(feedback.textContent, "Live limit update could not be verified.");
  assert.match(pids.card.textContent, /Limit 700/);
  assert.equal(pids.value.textContent, "188 *");
  assert.equal(writes.length, 3, "an unverified update does not trigger a retry");

  pids.apply.dispatch("click");
  resolveApply({ ok: true, status: null });
  await Promise.resolve();
  assert.equal(pids.value.textContent, "700", "the staged value is not proof of the effective limit");
  assert.equal(stamp.textContent, "2026-01-01 00:00:02 UTC");
  assert.equal(chart.getAttribute("points"), points);

  pids.plus.dispatch("click");
  pids.apply.dispatch("click");
  assert.deepEqual(writes.at(-1), { pids: 1212 });
  const updated = { cpu_cores: 1.75, memory_bytes: 1.5 * GiB, pids: 1212 };
  resolveApply({ ok: true, status: sample(4, updated), limits: { pids: 1212 } });
  await Promise.resolve();
  assert.equal(pids.value.textContent, "1212");
  assert.equal(stamp.textContent, "2026-01-01 00:00:04 UTC");
  assert.equal(chart.getAttribute("points").split(" ").length, 3, "append the accompanying sample once");
});

test("Todo changes retain Sidebar disclosure nodes and stale session replies cannot render", async () => {
  const doc = fakeDocument();
  const rail = doc.createElement("aside");
  const footer = doc.createElement("p");
  rail.append(footer);
  const ac = new AbortController();
  let sid = "ses_alpha";
  let response = { session_id: sid, todos: [
    { content: "Keep the first row", status: "completed" }, { content: "Finish second", status: "pending" },
  ] };
  const sidebar = mountSessionSidebar({
    document: doc, rail, beforeNode: footer, alive: () => !ac.signal.aborted, listenerOptions: { signal: ac.signal },
    getSessionId: () => sid, runLive: () => response,
  });
  const sections = () => rail.findAll(node => node.localName === "details");
  try {
    await sidebar.refresh();
    const [context, todo] = sections();
    todo.open = false;
    const first = todo.findAll(node => node.localName === "li")[0];
    response.todos[1].status = "in_progress";
    await sidebar.refresh();
    assert.deepEqual(sections(), [context, todo]);
    assert.equal(todo.open, false);
    assert.equal(todo.findAll(node => node.localName === "li")[0], first);
    assert.match(todo.textContent, /◐ Finish second/);

    let reply;
    response = new Promise(resolve => { reply = resolve; });
    const pending = sidebar.refresh();
    sidebar.setSelection("ses_beta");
    sid = "ses_beta";
    sidebar.setSelection("ses_alpha");
    sid = "ses_alpha";
    reply({ session_id: sid, todos: [{ content: "Stale row", status: "pending" }] });
    await pending;
    assert.doesNotMatch(rail.textContent, /Stale row/);
    response = { session_id: "ses_beta", todos: [{ content: "Wrong session", status: "pending" }] };
    await sidebar.refresh();
    assert.doesNotMatch(rail.textContent, /Wrong session/);
  } finally {
    ac.abort();
  }
});

test("createLiveComposerView animates Send spinner while in flight and stops on acknowledgement", async () => {
  const doc = fakeDocument();
  const mount = doc.createElement("div");
  mount.id = "workspace-studio-composer";
  let sel = { sessionID: NEW_CHAT_DRAFT_ID, generation: 1 };
  const sent = [];
  let releaseSend = null;
  const composer = createLiveComposerView(mount, () => sel, action => {
    sent.push(action);
    return new Promise(resolve => { releaseSend = resolve; });
  });
  composer.refresh();
  composer.setText("/btw test");
  assert.equal(composer.getText(), "/btw test");
  const editor = mount.findAll(n => n.localName === "textarea")[0];
  const sendBtn = mount.findAll(n => n.localName === "button" && n.classList.contains("send"))[0];
  assert.ok(!sendBtn.classList.contains("is-sending"));

  // Shift+Enter must NOT submit
  editor.dispatch("keydown", { key: "Enter", code: "Enter", shiftKey: true, keyCode: 13 });
  assert.equal(sent.length, 0);

  // Enter even with stale Linux IBus/Wayland isComposing=true + keyCode=13 (not 229) submits cleanly
  editor.dispatch("keydown", { key: "Enter", code: "Enter", isComposing: true, keyCode: 13 });
  assert.ok(sendBtn.classList.contains("is-sending"));
  assert.equal(sendBtn.getAttribute("aria-busy"), "true");
  assert.ok(sendBtn.textContent.includes("Sending"));
  releaseSend({ status: "handled", message: "Done." });
  for (let i = 0; i < 4; i++) await Promise.resolve();
  assert.ok(!sendBtn.classList.contains("is-sending"));
  assert.equal(sendBtn.getAttribute("aria-busy"), "false");
  assert.equal(sent.length, 1);
  assert.equal(sent[0].text, "/btw test");
  assert.equal(composer.getText(), "");

  // Active IME composition (isComposing=true, keyCode=229) must NOT submit
  composer.setText("/btw ime");
  editor.dispatch("keydown", { key: "Enter", code: "Enter", isComposing: true, keyCode: 229 });
  assert.equal(sent.length, 1);

  // NumpadEnter submits cleanly
  editor.dispatch("keydown", { key: "Enter", code: "NumpadEnter", keyCode: 13 });
  assert.equal(sent.length, 2);
  releaseSend({ status: "handled", message: "Done." });
  for (let i = 0; i < 4; i++) await Promise.resolve();
  assert.equal(composer.getText(), "");

  // Option A: Per-session in-memory drafts survive tab switches with stable <textarea> DOM node
  sel = { sessionID: "ses_alpha", generation: 2 };
  composer.refresh();
  const editorNode = mount.findAll(n => n.localName === "textarea")[0];
  composer.setText("unfinished note for alpha");
  assert.equal(composer.getText(), "unfinished note for alpha");

  // Switch to ses_beta -> starts clean for beta without destroying <textarea>
  sel = { sessionID: "ses_beta", generation: 3 };
  composer.refresh();
  assert.strictEqual(mount.findAll(n => n.localName === "textarea")[0], editorNode);
  assert.equal(composer.getText(), "");
  composer.setText("beta message");

  // Switch back to ses_alpha -> restores alpha's exact draft
  sel = { sessionID: "ses_alpha", generation: 4 };
  composer.refresh();
  assert.equal(composer.getText(), "unfinished note for alpha");
  assert.equal(editorNode.value, "unfinished note for alpha");

  // Switch to ses_beta and send -> clears beta's draft permanently while keeping alpha's draft
  sel = { sessionID: "ses_beta", generation: 5 };
  composer.refresh();
  assert.equal(composer.getText(), "beta message");
  const betaSend = composer.triggerSend();
  releaseSend({ status: "queued" });
  await betaSend;
  assert.equal(composer.getText(), "");

  sel = { sessionID: "ses_alpha", generation: 6 };
  composer.refresh();
  assert.equal(composer.getText(), "unfinished note for alpha");
  sel = { sessionID: "ses_beta", generation: 7 };
  composer.refresh();
  assert.equal(composer.getText(), "");

  // clear() (pagehide / teardown) wipes all saved in-memory drafts
  composer.clear();
  sel = { sessionID: "ses_alpha", generation: 8 };
  composer.refresh();
  assert.equal(composer.getText(), "");

  // Bare uploaded attachment filenames without / do not auto-link in inline code spans,
  // while paths with /, :line refs, and known root project files still link cleanly.
  assert.equal(parsePreviewableFileRef("uploaded_deck.pdf", { requirePath: true }), null);
  assert.deepEqual(parsePreviewableFileRef("uploaded_deck.pdf"), { path: "uploaded_deck.pdf", line: null });
  assert.deepEqual(parsePreviewableFileRef("src/oc_box/app.py:12", { requirePath: true }), { path: "src/oc_box/app.py", line: 12 });
  assert.deepEqual(parsePreviewableFileRef("README.md", { requirePath: true }), { path: "README.md", line: null });

  // A link target may hold spaces; a path picked out of a sentence may not.
  assert.equal(parsePreviewableFileRef("notes/my file.txt"), null);
  const link = { link: true };
  for (const target of ["notes/my file.txt", "notes/my%20file.txt"]) {
    assert.deepEqual(parsePreviewableFileRef(target, link), { path: "notes/my file.txt", line: null });
  }
  for (const target of ["%2e%2e/out.txt", "javascript%3Ax.txt", "%2F%2Fhost/x.txt", ".ssh/a b.txt", "a%0Ab.txt", "dir/my%2F.env"]) {
    assert.equal(parsePreviewableFileRef(target, link), null, target);
  }
  const rendered = renderMarkdown(fakeDocument(), "[One](<notes/my file (1).txt>) and [Two](notes/other%20file.md \"title\")");
  assert.deepEqual(
    rendered.querySelectorAll(".studio-file-link").map(button => button.getAttribute("data-file-path")),
    ["notes/my file (1).txt", "notes/other file.md"],
  );
});

test("createLiveTranscriptView renders draft welcome state and staged revert banner", () => {
  const doc = fakeDocument();
  const parent = doc.createElement("section");
  const mount = doc.createElement("div");
  mount.id = "workspace-studio-transcript";
  parent.append(mount);
  const sel = { sessionID: "ses_rev", generation: 1 };
  const view = createLiveTranscriptView(mount, () => sel);
  view.showDraft({ agent: "build", model: { providerID: "copilot", id: "gpt-5" } });
  assert.ok(mount.textContent.includes("New chat"));
  assert.ok(mount.textContent.includes("Agent: build"));
  assert.ok(mount.textContent.includes("copilot/gpt-5"));

  const ticket = view.begin();
  const ok = view.commit(ticket, {
    sessionID: "ses_rev",
    title: "Revert test",
    hasEarlier: false,
    revert: { messageID: "msg_u2" },
    messages: [
      { id: "msg_u1", role: "user", text: "keep", truncated: false, created: 1700000000000 },
      { id: "msg_u2", role: "user", text: "undo me", truncated: false, created: 1700000001000 },
    ],
  });
  assert.equal(ok, true);
  assert.ok(mount.textContent.includes("/redo"));
  const reverted = mount.findAll(n => n.classList.contains("is-reverted"));
  assert.equal(reverted.length, 1);
});

test("web_manager_slash: autocomplete ranking, pickers, built-ins, server commands, draft promotion, and !shell", async () => {
  assert.deepEqual(parseSlashInput("/rename My New Title"), { name: "rename", args: "My New Title" });
  assert.deepEqual(parseSlashInput("/github:pr 42"), { name: "github:pr", args: "42" });
  assert.equal(parseSlashInput("not a slash command"), null);

  const ranked = rankSlashCommands(BUILTIN_COMMANDS, "ren");
  assert.equal(ranked[0].name, "rename");

  const doc = fakeDocument();
  const mount = doc.createElement("div");
  mount.id = "workspace-studio-composer";
  let curSid = "ses_slash1";
  let draftModel = null;
  let draftAgent = "";
  let newDraftCalls = 0;
  let activeMarks = 0;
  const inspected = [];
  const actions = [];
  const renamed = [];
  let slash = null;

  const composer = createLiveComposerView(
    mount,
    () => ({ sessionID: curSid, generation: 1 }),
    async req => slash.executeSlash(req.text, req.files, req.onProgress),
    {
      onInput: (t, ed) => slash?.onInput(t, ed),
      onKeyDown: (ev, ed) => slash?.onKeyDown(ev, ed) === true,
    },
  );
  composer.refresh();

  slash = mountLiveSlashCommands({
    document: doc,
    composerMount: mount,
    composer,
    alive: () => true,
    runLive: async (kind, body) => {
      actions.push({ kind, body });
      if (kind === 12) {
        return {
          commands: [
            { name: "review", description: "Review uncommitted changes" },
            { name: "exa:search", description: "MCP search prompt" },
          ],
          skills: [{ id: "opencode", name: "OpenCode", description: "Docs" }],
          agents: [{ id: "build", name: "Build", mode: "primary", description: "Default" }],
          models: [{ id: "gpt-5", providerID: "copilot", providerName: "Copilot", name: "GPT-5", variants: ["high"] }],
          current: { sessionID: curSid, agent: "build", model: { providerID: "copilot", id: "gpt-5" } },
        };
      }
      if (kind === 13) return { ok: true, message: "Applied." };
      return { ok: true };
    },
    action: async (kind, body) => {
      actions.push({ kind, body });
      if (kind === 12) {
        return {
          commands: [
            { name: "review", description: "Review uncommitted changes" },
            { name: "exa:search", description: "MCP search prompt" },
          ],
          skills: [{ id: "opencode", name: "OpenCode", description: "Docs" }],
          agents: [{ id: "build", name: "Build", mode: "primary", description: "Default" }],
          models: [{ id: "gpt-5", providerID: "copilot", providerName: "Copilot", name: "GPT-5", variants: ["high"] }],
          current: { sessionID: curSid, agent: "build", model: { providerID: "copilot", id: "gpt-5" } },
        };
      }
      const parsed = body ? JSON.parse(body) : {};
      if (kind === 13 && parsed.action === "btw") return { ok: true, kind: "btw", prompt: parsed.prompt, text: "**42**", cost: 0.002 };
      if (kind === 13 && parsed.action === "mcps") return { ok: true, kind: "mcps", servers: [{ name: "exa", status: "connected", title: "Exa" }] };
      if (kind === 13 && parsed.action === "diff") return { ok: true, kind: "diff", files: [{ file: "a.py", additions: 5, deletions: 1, patch: "+hi" }] };
      if (kind === 13 && parsed.action === "rename") return { ok: true, title: parsed.title, message: "Renamed." };
      if (kind === 13 && parsed.action === "command") return { ok: true, status: "queued", message: `Ran /${parsed.name}.` };
      if (kind === 13 && parsed.action === "shell") return { ok: true, status: "queued", message: "Shell queued." };
      if (kind === 14 && parsed.action === "create_and_send") return { ok: true, status: "queued", switchSession: "ses_from_cmd", session: { id: "ses_from_cmd", title: "Review" } };
      return { ok: true, status: "queued", message: "OK" };
    },
    renderMarkdown,
    isDraft: () => curSid === NEW_CHAT_DRAFT_ID,
    getSessionId: () => curSid,
    openNewChatDraft: () => { newDraftCalls += 1; curSid = NEW_CHAT_DRAFT_ID; },
    promoteDraftSession: sid => { curSid = sid; },
    switchSession: async sid => { curSid = sid; },
    reloadTranscript: () => {},
    refreshRail: async () => {},
    refreshSidebar: () => {},
    renameSessionLocal: (sid, t) => renamed.push({ sid, t }),
    setDraftModel: m => { draftModel = m; },
    setDraftAgent: a => { draftAgent = a; },
    getDraftPrefs: () => ({ model: draftModel, agent: draftAgent }),
    openInspectorTab: k => inspected.push(k),
    focusRailSearch: () => inspected.push("sessions-search"),
    markChatActive: () => { activeMarks += 1; },
  });

  await slash.ensureCatalog(true);

  // Typing "/" opens popover containing built-in, server, and MCP commands
  composer.setText("/");
  const pop = mount.findAll(n => n.id === "studio-slash-popover")[0];
  assert.equal(pop.hidden, false);
  assert.ok(pop.textContent.includes("/review"));
  assert.ok(pop.textContent.includes("/exa:search"));
  assert.ok(pop.textContent.includes("/compact"));

  // Typing "/rev" + Tab completes "/review " and hides popover
  composer.setText("/rev");
  const handledTab = slash.onKeyDown({ key: "Tab", isTrusted: true, preventDefault() {} });
  assert.equal(handledTab, true);
  assert.equal(composer.getText(), "/review ");
  assert.equal(pop.hidden, true);

  // Server command execution dispatches kind=13 action=command
  const revRes = await slash.executeSlash("/review HEAD~1", [], null);
  assert.equal(revRes.status, "queued");
  assert.equal(activeMarks, 1);

  // /btw renders Markdown card without mutating history
  const btwRes = await slash.executeSlash("/btw what is 6*7?", [], null);
  assert.equal(btwRes.status, "handled");
  const card = mount.findAll(n => n.id === "studio-slash-card")[0];
  assert.equal(card.hidden, false);
  assert.ok(card.textContent.includes("42"));

  // /mcps, /diff, /rename, /settings, !shell
  await slash.executeSlash("/mcps");
  assert.ok(card.textContent.includes("connected"));
  await slash.executeSlash("/diff");
  assert.ok(card.textContent.includes("a.py"));
  await slash.executeSlash("/rename Sprint 9");
  assert.deepEqual(renamed, [{ sid: "ses_slash1", t: "Sprint 9" }]);
  await slash.executeSlash("/settings");
  assert.deepEqual(inspected, ["settings"]);
  await slash.executeSlash("!git status");
  assert.equal(activeMarks, 2);

  // /new -> draft mode -> /model sets draftModel -> server /review promotes via kind=14 create_and_send
  await slash.executeSlash("/new");
  assert.equal(newDraftCalls, 1);
  assert.equal(curSid, NEW_CHAT_DRAFT_ID);
  await slash.executeSlash("/model copilot/gpt-5#high");
  assert.deepEqual(draftModel, { providerID: "copilot", id: "gpt-5", variant: "high" });
  await slash.executeSlash("/agent build");
  assert.equal(draftAgent, "build");
  const draftCmdRes = await slash.executeSlash("/review main");
  assert.equal(draftCmdRes.status, "queued");
  assert.equal(curSid, "ses_from_cmd");
  const lastDraftCall = actions.at(-1);
  assert.equal(lastDraftCall.kind, 14);
  const lastDraftPayload = JSON.parse(lastDraftCall.body);
  assert.deepEqual(lastDraftPayload.model, { providerID: "copilot", id: "gpt-5", variant: "high" });
  assert.equal(lastDraftPayload.agent, "build");
});

test("Vertical composer resizer, OpenCode inline timestamps, and persistent web dashboard settings", async () => {
  const doc = fakeDocument();
  const mainEl = doc.createElement("main");
  const status = doc.createElement("div");
  const tabs = doc.createElement("nav");
  const chatChoice = doc.createElement("div");
  const refresh = doc.createElement("button");

  const chatSection = doc.createElement("section");
  chatSection.id = "studio-chat";
  const transcriptMount = doc.createElement("div");
  transcriptMount.id = "workspace-studio-transcript";
  const composerMount = doc.createElement("div");
  composerMount.id = "workspace-studio-composer";
  const composeBox = doc.createElement("div");
  composeBox.className = "compose";
  composerMount.append(composeBox);
  chatSection.append(transcriptMount, composerMount);
  doc._byId.set("studio-chat", chatSection);
  doc._byId.set("workspace-studio-composer", composerMount);
  mainEl.append(chatChoice, chatSection, tabs, status);

  const transcript = createLiveTranscriptView(transcriptMount, () => ({ sessionID: "ses_ts", generation: 1 }));
  assert.equal(transcriptMount.dataset.inlineTimestamps, "true");
  const t = transcript.begin();
  transcript.commit(t, {
    sessionID: "ses_ts",
    title: "Timestamps",
    hasEarlier: false,
    messages: [
      { id: "msg_u1", role: "user", text: "hi", truncated: false, created: 1700000001000 },
      { id: "msg_a1", role: "assistant", text: "hello back", truncated: false, created: 1700000005000 },
    ],
  });
  const times = transcriptMount.findAll(n => n.localName === "time" && n.classList.contains("studio-msg-time"));
  assert.equal(times.length, 2); // Both You and OpenCode messages carry right-aligned UTC pill timestamps
  assert.equal(times[0].textContent, "2023-11-14 22:13:21 +00:00");
  assert.equal(times[1].textContent, "2023-11-14 22:13:25 +00:00");

  const savedCalls = [];
  const ac = new AbortController();
  let isAlive = true;
  const shell = mountLiveStudioShell({
    document: doc,
    mainEl,
    status,
    tabs,
    chatChoice,
    refresh,
    alive: () => isAlive,
    runLive: async (kind, body) => {
      if (kind === 8) {
        return {
          dashboard: { auto_refresh: true, refresh_interval: 7, theme: "slate", inline_timestamps: false, session_blink: false },
          preferences: {},
          logging: { available: true, directory: null, journald: false },
          ceilings: { available: true },
          configured_limits: {},
        };
      }
      if (kind === 9) {
        savedCalls.push(JSON.parse(body));
        return { ok: true, message: "Saved dashboard preferences." };
      }
      if (kind === 5) return { workspace: "demo", tuiStatus: "missing", tuiTabs: [], history: [] };
      return { ok: true };
    },
    listenerOptions: { signal: ac.signal },
    getSessionId: () => "ses_ts",
    switchSession: async () => {},
    onDashboardPrefsChange: p => {
      transcript.setInlineTimestamps(p.inlineTimestamps);
      shell?.setSessionBlink?.(p.sessionBlink);
    },
  });

  try {
    // 1. Vertical composer resizer mounted directly before composerMount
    const compDiv = chatSection.children.find(c => c.id === "studio-divider-composer");
    assert.ok(compDiv);
    assert.equal(compDiv.nextSibling, composerMount);
    compDiv.dispatch("keydown", { key: "ArrowUp" });
    assert.equal(chatSection.style.getPropertyValue("--studio-composer-h"), "160px");
    compDiv.dispatch("keydown", { key: "ArrowDown" });
    assert.equal(chatSection.style.getPropertyValue("--studio-composer-h"), "140px");
    compDiv.dispatch("dblclick");
    assert.equal(chatSection.style.getPropertyValue("--studio-composer-h"), "");

    // 2. Startup hydration applies saved theme, refresh interval, and inline_timestamps
    await shell.hydrateDashboardPrefs();
    assert.equal(doc.documentElement.dataset.studioTheme, "slate");
    assert.equal(transcriptMount.dataset.inlineTimestamps, "false");

    // 3. Toggling inline timestamps & session blink in Settings updates live & persists via kind=9 section=dashboard
    shell.handleLivePanel("settings");
    const tsCheckbox = mainEl.findAll(n => n.id === "studio-pref-web-inline-timestamps")[0];
    const blinkCheckbox = mainEl.findAll(n => n.id === "studio-pref-web-session-blink")[0];
    assert.ok(tsCheckbox && blinkCheckbox);
    assert.equal(tsCheckbox.checked, false);
    assert.equal(blinkCheckbox.checked, false);
    tsCheckbox.checked = true;
    tsCheckbox.dispatch("change");
    blinkCheckbox.checked = true;
    blinkCheckbox.dispatch("change");
    // Rapid third change while earlier saves are in flight must coalesce and persist final values!
    const intInput = mainEl.findAll(n => n.localName === "input" && n.type === "number")[0];
    intInput.value = "12";
    intInput.dispatch("change");
    for (let i = 0; i < 8; i++) await Promise.resolve();
    assert.equal(transcriptMount.dataset.inlineTimestamps, "true");
    assert.ok(savedCalls.length >= 1);
    assert.equal(savedCalls.at(-1).section, "dashboard");
    assert.equal(savedCalls.at(-1).values.refresh_interval, 12);
    assert.equal(savedCalls.at(-1).values.inline_timestamps, true);
    assert.equal(savedCalls.at(-1).values.session_blink, true);
  } finally {
    isAlive = false;
    ac.abort();
  }
});

test("Settings builds preferences from the host description, saves only edits and reloads on reopen", async () => {
  const doc = fakeDocument();
  const mainEl = doc.createElement("main");
  const status = doc.createElement("div");
  const tabs = doc.createElement("nav");
  mainEl.append(tabs, status);
  const server = {
    brand_new_thing: false,
    untouched: true,
    open_files: true,
    logo: "ascii",
    agents: "off",
  };
  const fields = () => [
    { key: "brand_new_thing", label: "Brand new thing", kind: "switch", value: server.brand_new_thing },
    { key: "untouched", label: "Untouched", kind: "switch", value: server.untouched },
    { key: "open_files", label: "Open files", kind: "switch", value: server.open_files, inherit: "installation policy", inherited: false },
    { key: "logo", label: "Logo", kind: "choice", value: server.logo, choices: [["ascii", "ASCII"], ["graphics", "Graphics"]] },
    { key: "agents", label: "Agents", kind: "number", value: server.agents, minimum: 1, maximum: 8 },
  ];
  const writes = [];
  let reads = 0;
  let dashboardSaves = true;
  let hold = null;
  const ac = new AbortController();
  const shell = mountLiveStudioShell({
    document: doc,
    mainEl,
    status,
    tabs,
    chatChoice: doc.createElement("div"),
    refresh: doc.createElement("button"),
    alive: () => true,
    runLive: async (kind, body) => {
      if (kind === 8) {
        reads += 1;
        const dashboard = { auto_refresh: true, refresh_interval: 2, theme: "navy", inline_timestamps: true, session_blink: true };
        return { dashboard, preferences: { ...server }, preference_fields: fields(), logging: {}, ceilings: {} };
      }
      if (kind === 9) {
        const request = JSON.parse(body);
        writes.push(request);
        if (request.section === "dashboard" && !dashboardSaves) return { ok: false, message: "Busy." };
        if (request.section === "logging") await hold;
        if (request.section === "preferences") Object.assign(server, request.values);
        return { ok: true, message: "Saved.", settings: { preferences: { ...server } } };
      }
      return { ok: true };
    },
    listenerOptions: { signal: ac.signal },
    getSessionId: () => "ses_prefs",
    switchSession: async () => {},
  });
  const settle = async () => { for (let i = 0; i < 8; i++) await Promise.resolve(); };
  const row = text => mainEl.findAll(n => n.localName === "label" && n.textContent.startsWith(text))[0];
  const control = text => row(text).findAll(n => n.localName === "input" || n.localName === "select")[0];
  const save = () => mainEl.findAll(n => n.localName === "button" && n.textContent === "Save workspace preferences")[0];

  try {
    shell.handleLivePanel("settings");
    await settle();
    assert.equal(control("Brand new thing").checked, false);
    assert.equal(control("Open files").value, "true");
    assert.equal(control("Agents").value, "off");

    // Unchanged controls are never written back.
    save().dispatch("click");
    await settle();
    assert.equal(writes.length, 0);

    control("Brand new thing").checked = true;
    control("Open files").value = "inherit";
    control("Agents").value = "4";
    save().dispatch("click");
    await settle();
    assert.deepEqual(writes.at(-1), {
      section: "preferences",
      values: { brand_new_thing: true, open_files: null, agents: 4 },
    });

    // A change made elsewhere shows when Settings is opened again.
    server.logo = "graphics";
    shell.handleLivePanel("status");
    shell.handleLivePanel("settings");
    await settle();
    assert.equal(control("Logo").value, "graphics");

    // An unsaved edit survives reopening.
    control("Untouched").checked = false;
    const before = reads;
    shell.handleLivePanel("status");
    shell.handleLivePanel("settings");
    await settle();
    assert.equal(reads, before);
    assert.equal(control("Untouched").checked, false);
    control("Untouched").checked = true;

    // Pause belongs to this page, so reloading Settings must not resume polling.
    const pause = () => mainEl.findAll(n => n.localName === "button" && ["Pause", "Resume"].includes(n.textContent))[0];
    pause().dispatch("click");
    shell.handleLivePanel("settings");
    await settle();
    assert.equal(pause().textContent, "Resume");

    // A failed dashboard autosave does not stop later reloads.
    dashboardSaves = false;
    const blink = () => mainEl.findAll(n => n.id === "studio-pref-web-session-blink")[0];
    blink().checked = false;
    blink().dispatch("change");
    await settle();
    server.logo = "ascii";
    shell.handleLivePanel("settings");
    await settle();
    assert.equal(control("Logo").value, "ascii");

    // Text typed while a save is in flight stays an unsaved edit.
    let release;
    hold = new Promise(resolve => { release = resolve; });
    control("Private log directory").value = "/tmp/a";
    mainEl.findAll(n => n.localName === "button" && n.textContent === "Save host logging")[0].dispatch("click");
    control("Private log directory").value = "/tmp/ab";
    release();
    await settle();
    shell.handleLivePanel("settings");
    await settle();
    assert.equal(control("Private log directory").value, "/tmp/ab");
  } finally {
    ac.abort();
  }
});

test("File preview bounds what it renders, says so outside the scroll area and opens line links as source", async () => {
  const doc = fakeDocument();
  let created = 0;
  const createElement = doc.createElement;
  const createTextNode = doc.createTextNode;
  doc.createElement = tag => { created++; return createElement(tag); };
  doc.createTextNode = text => { created++; return createTextNode(text); };
  let reply;
  const preview = mountLiveFilePreview({
    document: doc,
    mainEl: doc.createElement("main"),
    alive: () => true,
    runLive: async () => reply,
  });
  const find = selector => preview.modal.querySelectorAll(selector);
  const note = () => find(".studio-fp-truncated")[0];
  const show = async (kind, text, line = null) => {
    reply = { ok: true, kind, relPath: "big.md", name: "big.md", text, line, size: text.length };
    created = 0;
    await preview.open("big.md", line);
    return find(".studio-fp-line");
  };
  const many = "x\n".repeat(128 * 1024);
  const total = 128 * 1024 + 1;

  let rows = await show("code", many);
  assert.equal(rows.length, 5000);
  assert.equal(note().textContent, `Preview truncated: showing lines 1–5000 of ${total}.`);
  assert.equal(note().parentNode, find(".studio-fp-body")[0].parentNode);

  for (const kind of ["code", "markdown"]) {
    for (const line of [2, 5001, 70000, total]) {
      rows = await show(kind, many, line);
      assert.equal(rows.length, 5000);
      const marked = rows.filter(row => row.classList.contains("is-highlight"));
      assert.equal(marked.length, 1);
      assert.equal(marked[0].children[0].textContent, String(line));
    }
  }

  // Plain lines, markup-heavy lines and one markup-heavy line.
  for (const [text, shown] of [
    [many, /^Preview truncated: showing lines 1–\d+ of 131073\.$/u],
    ["`a` ".repeat(8).concat("\n").repeat(8000), /showing lines 1–\d+ of 8001\.$/u],
    ["*a* ".repeat(64 * 1024), /showing the start of the file, up to part of line 1 of 1\.$/u],
  ]) {
    await show("markdown", text);
    assert.equal(find(".studio-fp-md").length, 1);
    assert.ok(find(".studio-fp-md")[0].textContent.length > 0);
    assert.match(note().textContent, shown);
    // Halved attempts stop at the budget, so even the work stays bounded.
    assert.ok(created < 6 * 25000, `created ${created}`);
  }

  rows = await show("markdown", "# Title\n\nbody");
  assert.equal(rows.length, 0);
  assert.equal(note().hidden, true);
  rows = await show("code", "a\nb");
  assert.equal(rows.length, 2);
  assert.equal(note().hidden, true);
});

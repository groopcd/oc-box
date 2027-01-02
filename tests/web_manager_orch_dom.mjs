// Drives Studio's Factory panel over a small stand-in DOM built from the page's
// own markup, with the views the host sends. test_web_manager_orch.py runs it and
// checks the writes it prints against the protocol.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { setImmediate } from "node:timers/promises";
import { mountOrchestrator } from "../src/oc_box/web_manager_orch_panels.mjs";

const data = JSON.parse(readFileSync(process.argv[2], "utf8"));
const attribute = key => `data-${key.replace(/[A-Z]/gu, letter => `-${letter.toLowerCase()}`)}`;

function matches(node, compound) {
  const [, tag, rest] = /^([a-z0-9]*)(.*)$/u.exec(compound);
  if (tag && node.localName !== tag) return false;
  return Array.from(rest.matchAll(/\.([\w-]+)|\[([\w-]+)(?:="?([^"\]]*)"?)?\]|:(last-child)/gu))
    .every(([, name, attr, value, last]) => {
      if (name) return node.classList.contains(name);
      if (last) return node.parentElement?.children.at(-1) === node;
      return node.attrs.has(attr) && (value === undefined || node.attrs.get(attr) === value);
    });
}

function selects(node, selector) {
  const parts = selector.split(" ");
  if (!matches(node, parts.pop())) return false;
  for (let above = node.parentElement; above && parts.length; above = above.parentElement) {
    if (matches(above, parts.at(-1))) parts.pop();
  }
  return !parts.length;
}

class Element {
  constructor(document, tag) {
    Object.assign(this, { document, localName: tag, nodes: [], attrs: new Map(), listeners: [],
      parentElement: null, typed: "", checked: false, chosen: undefined, scrollTop: 0 });
  }
  get children() { return this.nodes.filter(node => node instanceof Element); }
  get cells() { return this.children; }
  get childElementCount() { return this.children.length; }
  get firstElementChild() { return this.children[0] ?? null; }
  get lastElementChild() { return this.children.at(-1) ?? null; }
  get nextElementSibling() {
    const all = this.parentElement?.children ?? [];
    return all[all.indexOf(this) + 1] ?? null;
  }
  get tree() { return this.children.flatMap(child => [child, ...child.tree]); }
  adopt(node) {
    if (node instanceof Element) {
      node.remove();
      node.parentElement = this;
    }
    return node;
  }
  append(...nodes) { for (const node of nodes) this.nodes.push(this.adopt(node)); }
  appendChild(node) { this.append(node); return node; }
  prepend(node) { this.nodes.unshift(this.adopt(node)); }
  insertBefore(node, before) {
    this.adopt(node);
    const at = before ? this.nodes.indexOf(before) : -1;
    this.nodes.splice(at < 0 ? this.nodes.length : at, 0, node);
    return node;
  }
  remove() {
    if (!this.parentElement) return;
    this.parentElement.nodes.splice(this.parentElement.nodes.indexOf(this), 1);
    this.parentElement = null;
  }
  replaceChildren(...nodes) {
    for (const child of this.children) child.remove();
    this.nodes = [];
    this.append(...nodes);
  }
  get textContent() { return this.nodes.map(node => node.textContent ?? node).join(""); }
  set textContent(value) { this.replaceChildren(...(value === "" ? [] : [String(value)])); }
  set innerHTML(_) { assert.fail("Factory text must not be parsed as HTML"); }
  contains(node) { return node === this || this.tree.includes(node); }
  get isConnected() { return this === this.document.body || Boolean(this.parentElement?.isConnected); }
  closest(selector) { return selects(this, selector) ? this : this.parentElement?.closest(selector) ?? null; }
  querySelectorAll(selector) { return this.tree.filter(node => selects(node, selector)); }
  querySelector(selector) { return this.querySelectorAll(selector)[0] ?? null; }
  getAttribute(name) { return this.attrs.get(name) ?? null; }
  setAttribute(name, value) { this.attrs.set(name, String(value)); }
  removeAttribute(name) { this.attrs.delete(name); }
  hasAttribute(name) { return this.attrs.has(name); }
  get dataset() {
    return new Proxy({}, {
      get: (_, key) => this.attrs.get(attribute(key)),
      set: (_, key, value) => { this.setAttribute(attribute(key), value); return true; },
      deleteProperty: (_, key) => { this.removeAttribute(attribute(key)); return true; },
    });
  }
  get className() { return this.attrs.get("class") ?? ""; }
  set className(value) { this.setAttribute("class", value); }
  get classList() {
    const names = () => this.className.split(" ").filter(Boolean);
    const set = (name, on) => {
      this.className = [...names().filter(other => other !== name), ...(on ? [name] : [])].join(" ");
    };
    return { contains: name => names().includes(name), add: name => set(name, true),
      remove: name => set(name, false), toggle: (name, on) => set(name, on ?? !names().includes(name)) };
  }
  get hidden() { return this.attrs.has("hidden"); }
  set hidden(value) { if (value) this.setAttribute("hidden", ""); else this.removeAttribute("hidden"); }
  get disabled() { return this.attrs.has("disabled"); }
  set disabled(value) { if (value) this.setAttribute("disabled", ""); else this.removeAttribute("disabled"); }
  get type() { return this.attrs.get("type") ?? (this.localName === "button" ? "submit" : "text"); }
  set type(value) { this.setAttribute("type", value); }
  get name() { return this.attrs.get("name"); }
  set name(value) { this.setAttribute("name", value); }
  get tabIndex() { return Number(this.attrs.get("tabindex") ?? -1); }
  set tabIndex(value) { this.setAttribute("tabindex", value); }
  get options() { return this.children.filter(node => node.localName === "option"); }
  get value() {
    if (this.localName !== "select") return this.typed;
    const options = this.options;
    if (this.chosen === null) return "";
    return (options.includes(this.chosen) ? this.chosen : options.find(option => !option.disabled))?.typed ?? "";
  }
  set value(value) {
    if (this.localName === "select") this.chosen = this.options.find(option => option.typed === value) ?? null;
    else this.typed = String(value);
  }
  get elements() {
    return new Proxy({}, { get: (_, name) => this.tree.find(node => node.name === name) });
  }
  reset() {
    for (const node of this.tree) {
      if (node.localName === "input" || node.localName === "textarea") Object.assign(node, { typed: "", checked: false });
      if (node.localName === "select") node.chosen = node.initial;
    }
  }
  focus() { this.document.focused = this; }
  scrollIntoView() {}
  getClientRects() {
    for (let node = this; node; node = node.parentElement) if (node.hidden) return [];
    return this.isConnected ? [{}] : [];
  }
  getBoundingClientRect() { return { left: 0, right: 0, top: 0, bottom: 0, width: 0, height: 0 }; }
  addEventListener(type, handler, options) { this.listeners.push({ type, handler, capture: options?.capture === true }); }
  dispatch(type, fields = {}) {
    let stopped = false, immediate = false;
    const event = { type, target: this, isTrusted: true, detail: 1, defaultPrevented: false, ...fields,
      preventDefault() { this.defaultPrevented = true; },
      stopPropagation() { stopped = true; },
      stopImmediatePropagation() { stopped = immediate = true; } };
    const path = [];
    for (let node = this; node; node = node.parentElement) path.push(node);
    const run = (node, capture) => {
      for (const listener of node.listeners) {
        if (immediate) return;
        if (listener.type === type && (node === this || listener.capture === capture)) listener.handler(event);
      }
    };
    for (const node of path.slice(1).reverse()) if (!stopped) run(node, true);
    for (const node of path) if (!stopped) run(node, false);
    return event;
  }
  // As a browser would: nothing from a disabled control; a submit button sends its form.
  click() {
    if (this.disabled) return;
    const box = this.localName === "input" && this.type === "checkbox";
    if (box) this.checked = !this.checked;
    const event = this.dispatch("click");
    if (event.defaultPrevented) {
      if (box) this.checked = !this.checked;
    } else if (box) this.dispatch("change");
    else if (this.localName === "button" && this.type === "submit") this.closest("form")?.dispatch("submit");
  }
}

function build(document, [tag, attrs, children]) {
  const node = new Element(document, tag);
  for (const [name, value] of Object.entries(attrs)) node.setAttribute(name, value);
  node.append(...children.map(child => typeof child === "string" ? child : build(document, child)));
  if (tag === "option") node.typed = attrs.value ?? node.textContent;
  if (tag === "select") node.initial = node.chosen = node.options.find(option => option.hasAttribute("selected"));
  return node;
}

async function mount(view) {
  let clock = 0, interval = () => {}, next = 0;
  const timers = new Map(), writes = [];
  const state = { view };
  const document = {
    hidden: false, listeners: [],
    get activeElement() { return this.focused?.isConnected ? this.focused : this.body; },
    createElement: tag => new Element(document, tag),
    addEventListener() {},
    elementFromPoint: () => null,
  };
  const window = {
    navigator: { onLine: true }, innerWidth: 1200, innerHeight: 800, crypto: globalThis.crypto,
    performance: { now: () => clock },
    setTimeout(handler, delay) { timers.set(++next, { handler, delay }); return next; },
    clearTimeout: id => timers.delete(id),
    setInterval(handler) { interval = handler; return 1; },
    clearInterval() {},
    requestAnimationFrame: () => 1,
    addEventListener() {},
    getSelection: () => "",
    Option: function (text, value) {
      const option = new Element(document, "option");
      option.textContent = text;
      option.typed = value;
      return option;
    },
  };
  document.defaultView = window;
  document.body = new Element(document, "body");
  const page = build(document, data.page);
  document.body.append(page);
  const panel = page.querySelector("section");
  panel.hidden = false;
  const runLive = async (kind, text) => {
    const { action, payload } = JSON.parse(text);
    if (kind === 25) {
      writes.push([action, payload]);
      return { orch: { status: "ok", data: action === "orch_start" ? { run_id: state.view.run.id } : { ok: true } } };
    }
    if (action === "orch_models") return { orch: { status: "ok", data: data.models } };
    if (action === "orch_diff") {
      return { orch: { status: "ok", data: data.diff[payload.offset === 0 ? 0 : 1] } };
    }
    return { orch: structuredClone(state.view) };
  };
  const api = mountOrchestrator({
    document, panel, tab: page.querySelector("button"), runLive, alive: () => true,
    listenerOptions: { signal: new AbortController().signal },
  });
  async function settle() {
    for (let turn = 0; turn < 20; turn++) {
      await setImmediate();
      for (const [id, timer] of timers) {
        if (timer.delay !== 0) continue;
        timers.delete(id);
        timer.handler();
      }
    }
  }
  const find = selector => panel.querySelector(selector);
  const button = (text, within = panel) => within.querySelectorAll("button")
    .find(node => node.textContent === text && node.getClientRects().length);
  // Time passes until the guarded controls on screen are armed.
  async function press(node) {
    assert.ok(node, "the control is shown");
    interval();
    clock += 1000;
    node.click();
    await settle();
  }
  const type = (node, value) => {
    node.value = value;
    node.dispatch("input");
  };
  async function read() {
    const waiting = Array.from(timers.values());
    timers.clear();
    for (const timer of waiting) timer.handler();
    await settle();
  }
  api.show();
  await settle();
  return { panel, find, button, press, type, read, settle, state, writes, said: () => find("[data-orch-feedback]").textContent };
}

const sent = [];
const { words } = data;

// The start form.
{
  const studio = await mount(data.views.plan);
  const form = studio.find("[data-orch-goal]");
  const fields = form.elements;
  fields.goal.focus();
  form.dispatch("focusin");
  await studio.settle();
  assert.equal(fields.reviewer2_model.options[0].textContent, "Same as the first");
  const [first, second] = data.models.models.filter(model => model.supported).map(model => model.model);
  fields.model.value = first;
  fields.reviewer2_model.value = second;
  fields.reviewer_web.checked = fields.ask_first.checked = true;
  form.dispatch("change");
  assert.ok(form.textContent.includes(data.views.plan.form.reviewer2));
  assert.ok(form.textContent.includes(data.views.plan.form.reviewer_web));
  fields.goal.value = "Add a command.";
  form.dispatch("submit");
  await studio.settle();
  fields.reviewer2_model.value = first;  // the first reviewer's: nothing of its own
  fields.reviewer_web.checked = fields.ask_first.checked = false;
  fields.goal.value = "Add another.";
  form.dispatch("change");
  assert.ok(!form.textContent.includes(data.views.plan.form.reviewer_web));
  form.dispatch("submit");
  await studio.settle();
  const [[, one], [, two]] = studio.writes;
  assert.deepEqual([one.reviewer2_model, one.reviewer_web, one.ask_first], [second, true, true]);
  for (const key of ["reviewer2_model", "reviewer_web", "ask_first"]) assert.equal(Object.hasOwn(two, key), false);
  sent.push(...studio.writes);
}

// A waiting plan.
{
  const studio = await mount(data.views.plan);
  const checks = studio.find("[data-orch-plan-checks]").textContent;
  assert.ok(checks.includes("(yours)"));
  assert.ok(checks.includes(words.required_fails));
  assert.ok(checks.includes(`${words.check_dropped}: old`));
  const warnings = studio.find("[data-orch-warnings]").textContent;
  assert.ok(warnings.includes(`Second reviewer: example-b/opus. ${data.views.plan.form.reviewer2}`));
  assert.ok(warnings.includes(data.views.plan.form.reviewer_web));
  await studio.press(studio.button("Ask for changes…"));
  const text = studio.find("[data-orch-plan] textarea");
  const send = studio.button("Send to the planner");
  await studio.press(send);
  assert.equal(studio.said(), "Say what to change first.");
  studio.type(text, "Split the tests out.");
  await studio.read();  // a new read keeps what was typed
  assert.equal(text.value, "Split the tests out.");
  await studio.press(send);
  assert.deepEqual(studio.writes, [["orch_revise",
    { run_id: data.views.plan.run.id, plan_revision: 1, comment: "Split the tests out." }]]);
  sent.push(...studio.writes);
}

// The planner's question.
{
  const studio = await mount(data.views.question);
  const card = studio.find("[data-orch-requests] section");
  assert.match(card.textContent, /Planner asks you a question/u);
  assert.ok(card.textContent.includes(data.views.question.run.requests[0].message));
  assert.deepEqual(card.querySelectorAll("button").map(node => node.textContent), ["Answer", "Skip"]);
  const answer = studio.button("Answer", card);
  answer.click();  // disarmed: it just appeared
  await studio.settle();
  assert.deepEqual(studio.writes, []);
  await studio.press(answer);
  assert.match(studio.said(), /Type your answer/u);
  studio.type(card.querySelector("textarea"), "é".repeat(501));
  await studio.press(answer);
  assert.match(studio.said(), /1,000 bytes/u);
  studio.type(card.querySelector("textarea"), "JSON.");
  await studio.press(answer);
  await studio.press(studio.button("Skip", card));
  assert.deepEqual(studio.writes.map(([, payload]) => [payload.answer, payload.message]),
    [["once", "JSON."], ["deny", ""]]);
  sent.push(...studio.writes);
}

// A ready result: replies, the user's checks, and what goes into a fix round.
{
  const studio = await mount(data.views.ready);
  const results = studio.find("[data-orch-results]");
  assert.ok(results.textContent.includes(words.replies));
  assert.equal(studio.find("[data-orch-asked-title]").textContent, words.asked_title);
  assert.ok(studio.find("[data-orch-replies]").textContent.includes("<b>Done.</b>\nSee the tests."));
  assert.ok(studio.find("[data-orch-checks] strong").textContent.endsWith("(yours)"));
  assert.ok(studio.find("[data-orch-flags]").textContent.includes("Protected by your required check"));
  assert.equal(studio.find("[data-orch-unused]").textContent,
    "Keep it small.\nsrc/example_cli.py:3: Handle the error.\nFinding r2:1");

  // A round that was not adopted gives everything back.
  const marks = studio.find("[data-orch-marks]");
  assert.equal(marks.hidden, false);
  assert.ok(marks.textContent.includes("Handle the error.") && marks.textContent.includes("Finding r2:1"));
  const pick = studio.find("[data-orch-reviews] input");
  assert.deepEqual([pick.checked, pick.dataset.pick], [true, "r2:1"]);
  await studio.press(studio.button("Remove", marks));
  pick.click();
  assert.equal(marks.hidden, true);

  // With nothing marked, this offer needs a message.
  const fix = studio.find('[data-orch-act="fix"]');
  const confirm = studio.find("[data-orch-run-confirm]");
  await studio.press(fix);
  assert.equal(confirm.querySelector("textarea").value, "Keep it small.");
  confirm.querySelector("textarea").value = "";
  await studio.press(studio.button("Start fix round"));
  assert.equal(studio.said(), "Say what to change first.");
  assert.deepEqual(studio.writes, []);
  await studio.press(studio.button("Not now"));

  // Lines of the diff, which arrives in two pages cut inside a line.
  await studio.press(studio.find("[data-orch-diff]"));
  await studio.press(studio.button("Load more"));
  const body = studio.find("[data-orch-viewer-body]");
  const form = studio.find("[data-orch-comment]");
  const line = start => body.querySelectorAll("span").find(span => span.textContent.startsWith(start));
  assert.equal(body.querySelectorAll("[data-orch-line]").length, 6);
  async function comment(start, place, text) {
    await studio.press(line(start));
    assert.equal(form.hidden, false);
    assert.equal(form.querySelector("p").textContent, `Comment on src/example_cli.py, ${place}`);
    form.querySelector("input").value = text;
    await studio.press(studio.button("Add comment", form));
    assert.equal(form.hidden, true);
    assert.ok(line(start).classList.contains("studio-orch-commented"));
  }
  await comment("-    return 0", "line 2 (removed)", "Why?");
  await comment("+    print(summary)", "line 3", "Log it instead.");
  await comment("diff --git", "the whole file", "Add a docstring.");
  // By keyboard: from the first line down to the context line after it.
  line("diff --git").dispatch("keydown", { key: "ArrowDown" });
  assert.equal(studio.panel.document.activeElement, line(" def main"));
  line(" def main").dispatch("keydown", { key: "Enter" });
  assert.equal(form.querySelector("p").textContent, "Comment on src/example_cli.py, line 1");
  form.querySelector("input").value = "é".repeat(251);
  await studio.press(studio.button("Add comment", form));
  assert.match(studio.said(), /500 bytes/u);
  form.querySelector("input").value = "Type it.";
  await studio.press(studio.button("Add comment", form));
  pick.click();

  // No message is needed with them.
  await studio.press(fix);
  assert.ok(confirm.textContent.includes("Sends 4 comments and 1 picked finding with it."));
  confirm.querySelector("textarea").value = "";
  await studio.press(studio.button("Start fix round"));
  const [[action, payload]] = studio.writes;
  assert.equal(action, "orch_fix");
  assert.deepEqual(payload.comments.map(item => [item.side, item.line, item.text]), [
    ["old", 2, "Why?"], ["new", 3, "Log it instead."], ["new", null, "Add a docstring."], ["new", 1, "Type it."]]);
  assert.deepEqual(payload.findings, [{ agent_id: "r2", number: 1 }]);
  assert.equal(payload.message, "");
  sent.push(...studio.writes);

  // Another result drops what was marked on this one.
  await studio.read();
  studio.state.view = data.views.replaced;
  await studio.read();
  assert.equal(marks.hidden, true);
  assert.equal(studio.find("[data-orch-reviews] input").checked, false);
}

// More than a write may take is not sent, and the confirmation stays.
{
  const studio = await mount(data.views.large);
  await studio.press(studio.find('[data-orch-act="fix"]'));
  await studio.press(studio.button("Start fix round"));
  assert.match(studio.said(), /too much to send/u);
  assert.ok(studio.button("Start fix round"));
  assert.deepEqual(studio.writes, []);
}

// A finished run is deleted only after its confirmation, and not once it changed.
{
  const studio = await mount(data.views.ready);
  const control = studio.find('[data-orch-act="delete"]');
  const box = studio.find("[data-orch-run-confirm]");
  const asked = `Delete this run? ${data.views.failed.words.delete}`;
  assert.equal(control.hidden, true);  // it waits to be applied
  studio.state.view = data.views.failed;
  await studio.read();
  assert.equal(control.hidden, false);
  await studio.press(control);
  assert.ok(box.textContent.includes(asked));
  await studio.press(studio.button("Keep it", box));
  assert.equal(box.hidden, true);
  await studio.press(control);
  studio.state.view = data.views.ready;
  await studio.read();
  assert.equal(box.hidden, true);
  assert.equal(studio.said(), "The run changed. Nothing was removed.");
  assert.deepEqual(studio.writes, []);
  studio.state.view = data.views.failed;
  await studio.read();
  await studio.press(control);
  await studio.press(studio.button("Delete run", box));
  assert.equal(studio.said(), "Removed from the list.");
  assert.deepEqual(studio.writes, [["orch_delete", { run_id: data.views.failed.run.id, kept: true }]]);
  sent.push(...studio.writes);
}

// Over SSH there is no such control.
{
  const studio = await mount(data.views.remote);
  assert.equal(studio.find('[data-orch-act="delete"]').hidden, true);
}

process.stdout.write(JSON.stringify(sent));

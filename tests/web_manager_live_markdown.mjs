import assert from "node:assert/strict";
import test from "node:test";
import { createLiveTranscriptView, renderMarkdown } from "../src/oc_box/web_manager_live_panels.mjs";

class FakeText {
  constructor(data) { this.nodeType = 3; this.data = String(data); }
  get textContent() { return this.data; }
}

class FakeElement {
  constructor(ownerDocument, tag) {
    this.ownerDocument = ownerDocument;
    this.localName = tag;
    this.className = "";
    this.id = "";
    this.children = [];
    this.parentNode = null;
    this.attrs = new Map();
    this.listeners = new Map();
    this.style = {};
    this._text = "";
    this.classList = {
      toggle: (name, enabled) => {
        const classes = new Set(this.className.split(/\s+/).filter(Boolean));
        if (enabled) classes.add(name);
        else classes.delete(name);
        this.className = [...classes].join(" ");
      },
    };
  }
  get firstChild() { return this.children[0] ?? null; }
  addEventListener(name, listener) { this.listeners.set(name, listener); }
  dispatch(name, event = {}) { this.listeners.get(name)?.({ target: this, isTrusted: true, ...event }); }
  click(isTrusted = true) { this.dispatch("click", { isTrusted }); }
  focus() { this.ownerDocument.activeElement = this; }
  setAttribute(k, v) { this.attrs.set(k, String(v)); }
  getAttribute(k) { return this.attrs.get(k) ?? null; }
  append(...nodes) {
    for (const n of nodes) {
      this.insertBefore(typeof n === "string" ? new FakeText(n) : n, null);
    }
  }
  insertBefore(node, ref) {
    node.parentNode?.removeChild(node);
    node.parentNode = this;
    const index = ref === null ? this.children.length : this.children.indexOf(ref);
    this.children.splice(index, 0, node);
  }
  removeChild(node) {
    const index = this.children.indexOf(node);
    if (index < 0) throw new Error("Node is not a child");
    this.children.splice(index, 1);
    node.parentNode = null;
  }
  replaceChildren(...nodes) {
    for (const node of [...this.children]) this.removeChild(node);
    this._text = "";
    this.append(...nodes);
  }
  hasChildNodes() { return this.children.length > 0 || this._text.length > 0; }
  set textContent(v) { this.children = []; this._text = String(v); }
  get textContent() {
    return this._text + this.children.map(c => c.textContent).join("");
  }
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
}

function fakeDocument() {
  const doc = {
    createElement(tag) { return new FakeElement(doc, tag); },
    createTextNode(text) { return new FakeText(text); },
    defaultView: { getComputedStyle: node => node.style },
  };
  return doc;
}

test("renderMarkdown formats headings, nested lists, indented code blocks, tables, and safe links without innerHTML", () => {
  const doc = fakeDocument();
  const sample = [
    "### Assessment — Live Studio",
    "",
    "1. **Root cause** in `web_manager_studio.css` with snake_case_ident:",
    "   - Nested item with *italic* and ~~old~~:",
    "     ```css",
    "     height: auto;",
    "     ```",
    "",
    "| Col A | Col B |",
    "| --- | ---: |",
    "| `x` | **ok** |",
    "",
    "---",
    "",
    "> Quoted note with [Docs](https://example.com/docs) and [Bad](javascript:alert(1)) and <script>boom()</script>",
  ].join("\n");

  const root = renderMarkdown(doc, sample);
  assert.equal(root.className, "studio-md");
  const headings = root.findAll(n => n.localName === "h5");
  assert.equal(headings.length, 1);
  assert.equal(headings[0].textContent, "Assessment — Live Studio");

  const pres = root.findAll(n => n.localName === "pre");
  assert.equal(pres.length, 1);
  assert.equal(pres[0].textContent, "height: auto;");

  const tables = root.findAll(n => n.localName === "table");
  assert.equal(tables.length, 1);
  assert.equal(tables[0].findAll(n => n.localName === "th").length, 2);
  assert.equal(tables[0].findAll(n => n.localName === "td").length, 2);

  // snake_case_ident must NOT italicize
  const ems = root.findAll(n => n.localName === "em");
  assert.deepEqual(ems.map(e => e.textContent), ["italic"]);

  // Only https:// link becomes <a>; javascript: and <script> stay inert text
  const links = root.findAll(n => n.localName === "a");
  assert.equal(links.length, 1);
  assert.equal(links[0].href, "https://example.com/docs");
  assert.equal(links[0].rel, "noopener noreferrer nofollow");
  assert.equal(root.findAll(n => n.localName === "script").length, 0);
  assert.ok(root.textContent.includes("<script>boom()</script>"));
  assert.ok(root.textContent.includes("javascript:alert(1)"));
});

test("createLiveTranscriptView accepts unclipped >4 KiB assistant messages and keeps user messages plain text", () => {
  const doc = fakeDocument();
  const mount = doc.createElement("div");
  mount.id = "workspace-studio-transcript";
  const view = createLiveTranscriptView(mount, () => ({ sessionID: "ses_live1", generation: 1 }));
  const ticket = view.begin();
  const longMd = "#### Details\n\n" + ("- Point with **bold** and `code`\n".repeat(320));
  assert.ok(longMd.length > 9000);
  const ok = view.commit(ticket, {
    sessionID: "ses_live1",
    title: "Long Live Chat",
    hasEarlier: false,
    messages: [
      { id: "msg_1", role: "user", text: "**keep user literal**", truncated: false },
      { id: "msg_2", role: "assistant", text: longMd, truncated: false },
    ],
  });
  assert.equal(ok, true);
  const articles = mount.findAll(n => n.localName === "article");
  assert.equal(articles.length, 2);
  // User message stays plain <p> with literal stars
  assert.equal(articles[0].findAll(n => n.localName === "strong").length, 1); // only "You"
  assert.ok(articles[0].textContent.includes("**keep user literal**"));
  // Assistant message renders rich Markdown with all 320 list items unclipped
  assert.equal(articles[1].findAll(n => n.localName === "li").length, 320);
  assert.equal(articles[1].findAll(n => n.className.includes("transcript-clipped")).length, 0);
});

test("Live transcript reuses validated rows across refresh, but never across generations", () => {
  const doc = fakeDocument();
  const mount = doc.createElement("div");
  mount.id = "workspace-studio-transcript";
  let generation = 1;
  const view = createLiveTranscriptView(mount, () => ({ sessionID: "ses_live", generation }));
  const initial = {
    sessionID: "ses_live", title: "Initial title", hasEarlier: false,
    messages: [
      { id: "msg_stable", role: "assistant", text: "**Keep this DOM**", truncated: false },
      { id: "msg_stream", role: "assistant", text: "First part", truncated: false },
    ],
  };
  const articles = () => mount.findAll(node => node.localName === "article");
  assert(view.commit(view.begin(), initial));
  const [stable, stream] = articles();
  const stableMarkdown = stable.findAll(node => node.className === "studio-md")[0];
  const next = {
    ...initial, title: "New title", hasEarlier: true, revert: { messageID: "msg_stream" },
    messages: [
      { ...initial.messages[0], completed: 1 },
      { ...initial.messages[1], text: "First part and second part" },
      { id: "msg_file", role: "user", text: "", truncated: false, files: [{ name: "file.txt", mime: "text/plain" }] },
    ],
  };
  assert(view.commit(view.beginRefresh(), next));
  assert.equal(articles()[0], stable);
  assert.equal(stable.findAll(node => node.className === "studio-md")[0], stableMarkdown);
  assert.notEqual(articles()[1], stream);
  assert.match(articles()[1].textContent, /second part/);
  assert.match(articles()[2].textContent, /file\.txt/);
  assert.match(articles()[2].className, /\bis-reverted\b/);

  const { revert: _revert, ...restored } = next;
  const file = articles()[2];
  assert(view.commit(view.beginRefresh(), { ...restored, messages: [next.messages[2], next.messages[0]] }));
  assert.deepEqual(articles(), [file, stable]);
  assert.doesNotMatch(file.className, /\bis-reverted\b/);
  assert(!view.commit(view.beginRefresh(), { ...next, messages: [next.messages[0], next.messages[0]] }));
  assert.deepEqual(articles(), [file, stable]);

  const stale = view.beginRefresh();
  generation += 2;
  assert(!view.commit(stale, next));
  assert(view.commit(view.begin(), next));
  assert.notEqual(articles()[0], stable);
});

test("createLiveTranscriptView renders and updates persistent thinking/tool activity bar without breaking transcript", () => {
  const doc = fakeDocument();
  const container = doc.createElement("div");
  const mount = doc.createElement("div");
  mount.id = "workspace-studio-transcript";
  container.append(mount);
  const view = createLiveTranscriptView(mount, () => ({ sessionID: "ses_act1", generation: 1 }));
  const ticket = view.begin();
  const ok = view.commit(ticket, {
    sessionID: "ses_act1",
    title: "Active Chat",
    hasEarlier: false,
    messages: [{ id: "msg_1", role: "user", text: "Run checks", truncated: false }],
    activity: {
      running: true,
      phase: "tool",
      label: "Running shell…",
      tools: ["shell"],
      jobs: 2,
    },
  });
  assert.equal(ok, true);
  const bar = container.children.find(n => n.id === "studio-thinking-bar");
  assert.ok(bar);
  assert.equal(bar.hidden, false);
  assert.ok(bar.textContent.includes("Running shell"));
  assert.ok(bar.textContent.includes("2 tasks"));

  view.setActivity(null);
  assert.equal(bar.hidden, true);
});

const message = (id, fields = {}) => ({ id: `msg_${id}`, role: "user", text: id, truncated: false, ...fields });

function paginationFixture() {
  const doc = fakeDocument();
  const mount = doc.createElement("div");
  mount.id = "workspace-studio-transcript";
  mount.clientTop = 0;
  mount.scrollTop = 0;
  mount.getBoundingClientRect = () => ({ top: 0 });
  const makeElement = doc.createElement;
  doc.createElement = tag => {
    const node = makeElement(tag);
    if (tag === "li") node.getBoundingClientRect = () => {
      const top = 80 + 20 * node.parentNode.children.indexOf(node) - mount.scrollTop;
      return { top, bottom: top + 20 };
    };
    return node;
  };
  const requests = [];
  const selection = { sessionID: "ses_paged", generation: 1 };
  let confirmed = true;
  const view = createLiveTranscriptView(mount, () => selection, {
    canReadEarlier: () => confirmed,
    readEarlier: (token, scope) => new Promise((resolve, reject) => {
      requests.push({ token, scope, resolve, reject });
    }),
  });
  const projection = (messages, fields = {}) => ({
    sessionID: selection.sessionID, title: "Live title", hasEarlier: true, messages, ...fields,
  });
  const button = () => mount.findAll(node => node.localName === "button")[0];
  const articles = () => mount.findAll(node => node.localName === "article");
  const texts = () => articles().map(article => article.findAll(node => node.localName === "p" ||
    node.className === "studio-md-p")[0].textContent);
  const commit = value => assert(view.commit(view.beginRefresh() ?? view.begin(), value));
  const confirm = value => { confirmed = value; view.updateEarlier(); };
  return { doc, mount, view, requests, selection, projection, button, articles, texts, commit, confirm };
}

test("Live pagination checks the selection, retries the exact cursor, and preserves a prepend anchor", async () => {
  const { doc, mount, view, requests, selection, projection, button, articles, texts, commit, confirm } = paginationFixture();
  const recent = [message("b"), message("c")];
  commit(projection(recent));
  assert.equal(button(), undefined);
  assert.match(mount.textContent, /not shown in this recent window/);
  assert(!view.commit(view.beginRefresh(), projection(recent, { earlier: "not valid" })));
  confirm(false);
  commit(projection(recent, { earlier: "first_A-1" }));
  const [b, c] = articles();
  const load = button();
  assert.equal(load.type, "button");
  assert.equal(load.textContent, "Load earlier messages");
  assert.equal(load.getAttribute("aria-disabled"), "true");
  load.click();
  assert.equal(requests.length, 0);
  confirm(true);
  load.click(false);
  assert.equal(requests.length, 0);
  load.click();
  load.click();
  assert.equal(requests.length, 1);
  assert.match(mount.textContent, /Loading earlier messages/);
  assert.equal(requests[0].token, "first_A-1");
  assert.deepEqual(requests[0].scope, selection);
  requests[0].reject(new Error("private error details"));
  await Promise.resolve();
  assert.match(mount.textContent, /Could not load earlier messages\. Try again/);
  assert.doesNotMatch(mount.textContent, /private error details|first_A-1/);

  load.click();
  assert.equal(requests[1].token, requests[0].token);
  requests[1].resolve(projection([message("private")], { sessionID: "ses_other" }));
  await Promise.resolve();
  assert.deepEqual(texts(), ["b", "c"]);
  assert.match(mount.textContent, /Try again/);

  load.click();
  requests[2].resolve(projection([], { earlier: "filtered_next" }));
  await Promise.resolve();
  assert.match(mount.textContent, /No visible messages in that page/);
  assert.equal(button(), load);
  load.click();
  assert.equal(requests[3].token, "filtered_next");
  mount.scrollTop = 90;
  const anchor = b.parentNode.getBoundingClientRect().top;
  load.focus();
  requests[3].resolve(projection([message("a"), recent[0]], { title: "Historical title" }));
  await Promise.resolve();
  assert.deepEqual(texts(), ["a", "b", "c"]);
  assert.deepEqual(articles().slice(1), [b, c]);
  assert.equal(b.parentNode.getBoundingClientRect().top, anchor);
  assert.equal(mount.scrollTop, 110);
  assert.equal(load.hidden, true);
  assert.equal(doc.activeElement.getAttribute("role"), "status");
  assert.match(mount.textContent, /Beginning of the conversation/);
  assert.doesNotMatch(mount.textContent, /Historical title|not shown in this recent window/);
});

test("Live pagination fetches once per upward wheel gesture even when the viewport stays at zero", async () => {
  const { mount, requests, selection, projection, button, articles, commit, confirm } = paginationFixture();
  commit(projection([message("recent")], { earlier: "first" }));
  assert.equal(requests.length, 0, "mounting at the top does not fetch");
  const wheel = (timeStamp, event = {}) => mount.dispatch("wheel", { timeStamp, deltaX: 0, deltaY: -35, ...event });
  mount.dispatch("scroll");
  wheel(1, { isTrusted: false });
  wheel(10, { deltaY: 40 });
  wheel(20, { deltaX: 60 });
  wheel(30, { ctrlKey: true });
  mount.scrollTop = 250;
  wheel(40);
  assert.equal(requests.length, 0);

  mount.scrollTop = 0;
  const anchor = articles()[0].parentNode;
  const anchorTop = anchor.getBoundingClientRect().top;
  wheel(60);
  button().click();
  wheel(70);
  assert.equal(requests.length, 1, "wheel and manual loading share the same in-flight page");
  assert.equal(requests[0].token, "first");
  assert.deepEqual(requests[0].scope, selection);
  requests[0].resolve(projection([message("older")], { earlier: "second" }));
  await Promise.resolve();
  assert.equal(anchor.getBoundingClientRect().top, anchorTop);
  assert.equal(mount.scrollTop, 20);
  wheel(90);
  assert.equal(requests.length, 1, "momentum after a fast receipt cannot fetch another page");

  mount.scrollTop = 0;
  mount.dispatch("scroll");
  confirm(false);
  wheel(290);
  confirm(true);
  wheel(310);
  assert.equal(requests.length, 1, "confirmation requires new input, not a held gesture");
  wheel(510);
  assert.equal(requests.length, 2);
  assert.equal(requests[1].token, "second");
  requests[1].resolve(projection([message("oldest")], { hasEarlier: false }));
  await Promise.resolve();
  mount.scrollTop = 0;
  wheel(710);
  assert.equal(requests.length, 2, "no more reads after the last page");
});

test("Live pagination handles upward touch and keyboard only in the transcript scroller", async () => {
  const { doc, mount, requests, selection, projection, articles, commit } = paginationFixture();
  commit(projection([message("recent")], { earlier: "first" }));
  assert.equal(mount.tabIndex, 0);
  const nested = doc.createElement("pre");
  nested.style.overflowY = "auto";
  nested.scrollHeight = 250;
  nested.clientHeight = 100;
  const text = doc.createElement("code");
  nested.append(text);
  articles()[0].append(nested);
  const point = (clientY, fields = {}) => ({ identifier: 1, clientX: 0, clientY, ...fields });
  const touchStart = (event = {}) => mount.dispatch("touchstart", { touches: [point(30)], ...event });
  const touchEnd = (end = point(80)) => mount.dispatch("touchend", { touches: [], changedTouches: [end] });
  doc.createElement("textarea").dispatch("keydown", { key: "Home" });
  mount.dispatch("keydown", { key: "PageUp", target: text });
  mount.dispatch("wheel", { deltaX: 0, deltaY: -50, timeStamp: 10, target: text });
  touchStart({ target: text });
  touchEnd();
  touchStart();
  touchEnd(point(5));
  touchStart();
  touchEnd(point(80, { clientX: 100 }));
  touchStart();
  mount.dispatch("touchcancel");
  touchEnd();
  assert.equal(requests.length, 0);

  mount.scrollTop = 150;
  mount.dispatch("keydown", { key: "Home" });
  assert.equal(requests.length, 0);
  touchStart();
  mount.scrollTop = 0;
  touchEnd();
  assert.equal(requests[0].token, "first");
  touchStart();
  requests[0].resolve(projection([], { earlier: "second" }));
  await Promise.resolve();
  touchEnd();
  mount.dispatch("keydown", { key: "ArrowUp", repeat: true });
  mount.dispatch("keydown", { key: "Home", shiftKey: true });
  mount.dispatch("keydown", { key: "PageDown" });
  assert.equal(requests.length, 1, "ignore in-flight touch, held keys and non-scrolling shortcuts");

  for (const [index, key] of ["Home", "PageUp", "ArrowUp"].entries()) {
    mount.dispatch("keydown", { key });
    assert.equal(requests.length, index + 2);
    requests.at(-1).resolve(projection([], { earlier: `keyboard_${index}` }));
    await Promise.resolve();
  }
  touchStart();
  selection.generation += 1;
  commit(projection([message("replacement")], { earlier: "new_generation" }));
  touchEnd();
  assert.equal(requests.length, 4, "a gesture begun on a different transcript cannot read history");
});

test("Live pagination retains the rolling-window bridges and discards a pending page when continuity is lost", async () => {
  const { mount, requests, projection, button, articles, texts, commit } = paginationFixture();
  const [a, b, d, e] = ["a", "b", "d", "e"].map(id => message(id));
  const c = message("c", { role: "assistant" });
  commit(projection([a, b, c], { earlier: "boundary_a" }));
  const [aNode, bNode, cNode] = articles();
  button().click();
  commit(projection([b, { ...c, text: "c streaming" }, d], { earlier: "boundary_b" }));
  assert.deepEqual(texts(), ["a", "b", "c streaming", "d"]);
  assert.deepEqual(articles().slice(0, 2), [aNode, bNode]);
  assert.notEqual(articles()[2], cNode);
  requests[0].resolve(projection([message("older"), a], { earlier: "older_next" }));
  await Promise.resolve();
  const [olderNode, , , streaming, dNode] = articles();
  commit(projection([{ ...c, text: "c streaming", completed: 10 }, d, e], { earlier: "boundary_c" }));
  assert.deepEqual(texts(), ["older", "a", "b", "c streaming", "d", "e"]);
  assert.deepEqual(articles().slice(0, 5), [olderNode, aNode, bNode, streaming, dNode]);
  button().click();
  assert.equal(requests[1].token, "older_next");
  commit(projection([message("new")], { earlier: "new_boundary" }));
  assert.match(mount.textContent, /history changed.*latest verified messages/i);
  requests[1].resolve(projection([message("stale")], { earlier: "stale_boundary" }));
  await Promise.resolve();
  assert.deepEqual(texts(), ["new"]);
  button().click();
  assert.equal(requests[2].token, "new_boundary");
  requests[2].resolve(projection([], { earlier: "new_boundary" }));
  await Promise.resolve();
  assert.match(mount.textContent, /Try again/);
});

test("Live pagination drops revised history and ignores receipts from a superseded generation", async () => {
  const { view, mount, requests, selection, projection, button, texts, commit } = paginationFixture();
  const assistant = message("recent", { role: "assistant", completed: 10 });
  commit(projection([assistant], { earlier: "start" }));
  button().click();
  requests[0].resolve(projection([message("old")], { earlier: "next" }));
  await Promise.resolve();
  assert.deepEqual(texts(), ["old", "recent"]);
  const edited = { ...assistant, text: "revised" };
  commit(projection([edited], { earlier: "after_edit" }));
  assert.match(mount.textContent, /history changed/);
  assert.deepEqual(texts(), ["revised"]);
  button().click();
  requests[1].resolve(projection([message("old_again")], { earlier: "edit_next" }));
  await Promise.resolve();
  const revert = { messageID: assistant.id };
  commit(projection([edited], { earlier: "revert_start", revert }));
  assert.deepEqual(texts(), ["revised"]);
  assert.match(mount.textContent, /Reverted turn staged/);

  button().click();
  assert.equal(requests[2].token, "revert_start");
  selection.generation += 2;
  commit(projection([message("same_id_new_generation")], { earlier: "fresh" }));
  requests[2].resolve(projection([message("superseded")]));
  await Promise.resolve();
  assert.deepEqual(texts(), ["same_id_new_generation"]);
  button().click();
  assert.equal(requests[3].token, "fresh");
  view.invalidateEarlier();
  requests[3].resolve(projection([message("pre_revert")]));
  await Promise.resolve();
  assert.deepEqual(texts(), ["same_id_new_generation"]);
});

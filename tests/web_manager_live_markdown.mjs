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
    this.attrs = new Map();
    this.style = {};
    this._text = "";
  }
  setAttribute(k, v) { this.attrs.set(k, String(v)); }
  getAttribute(k) { return this.attrs.get(k) ?? null; }
  append(...nodes) {
    for (const n of nodes) {
      this.children.push(typeof n === "string" ? new FakeText(n) : n);
    }
  }
  replaceChildren(...nodes) { this.children = []; this._text = ""; this.append(...nodes); }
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

test("createLiveTranscriptView renders and updates persistent thinking/tool activity bar without breaking transcript", () => {
  const doc = fakeDocument();
  const container = doc.createElement("div");
  const mount = doc.createElement("div");
  mount.id = "workspace-studio-transcript";
  mount.parentNode = container;
  container.insertBefore = (node) => { container.children.push(node); node.parentNode = container; };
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

// Studio's Factory orchestrator view. Every string from the coordinator comes from
// models, agents and project files: it only ever becomes text.

const encoder = new TextEncoder();
const RUN = /^F-[0-9a-f]{16}$/u;
const GOAL_BYTES = 4000, MESSAGE_BYTES = 2000, ANSWER_BYTES = 1000;
const COMMENT_BYTES = 500, PATH_BYTES = 200;  // of one comment on the diff, and of its file's path
const COMMENTS = 12, PICKED = 10;  // per fix round
const REQUEST_BYTES = 16000;  // a little below the 16 KiB a write may take
const HUNK = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/u;
const POLL_MS = 1000, BADGE_MS = 10000, CATALOG_RETRY_MS = 15000;
const ENTRIES_SHOWN = 500;
const ARM_MS = 800;  // as in the Textual view: before a card that changed can be allowed
const GUARD_MS = 100;

const GROUPS = [["needs_you", "Needs you"], ["working", "Working"], ["done", "Done"], ["failed", "Failed"]];
const RUN_STATES = {
  planning: "Planning", awaiting_plan: "Waiting for your approval", preparing: "Preparing",
  building: "Building", combining: "Combining", verifying: "Verifying", ready: "Ready to apply",
  applying: "Applying", applied: "Applied", discarded: "Discarded", failed: "Failed",
  stopped: "Stopped", uncertain: "Unconfirmed",
};
const FINISHED = ["applied", "discarded", "failed", "stopped", "uncertain"];
const AGENT_STATES = {
  queued: "Queued", preparing: "Preparing", working: "Working", asking: "Needs you",
  finishing: "Finishing", done: "Done", failed: "Failed", stopped: "Stopped",
};
const AGENT_ENDED = ["done", "failed", "stopped"];
const ROLES = { planner: "Planner", builder: "Builder", reviewer: "Reviewer" };
const NAMES = { planner: "Planner", resolver: "Resolver", r1: "Reviewer 1", r2: "Reviewer 2" };
const STAGES = { plan: "Plan", build: "Build in parallel", combine: "Combine", verify: "Verify", apply: "Apply" };
const STAGE_STATES = { waiting: "Waiting", active: "In progress", done: "✓ Done", failed: "Failed" };
const FLAGS = {
  symlink: "Symbolic link", submodule: "Submodule", opencode: "OpenCode configuration",
  "git-hook": "Git hook", ci: "CI configuration", tooling: "Developer tooling",
  build: "Build file", script: "Script", executable: "Executable file",
  "ignore-rules": "Changes ignore rules", "not-shown": "Content not shown in the diff",
  ignored: "Git ignores it: git status will not show it",
  "required-check": "Protected by your required check",
};
const CHECK_STATES = { waiting: "Waiting", running: "Running", passed: "Passed", failed: "Failed", timeout: "Timed out" };
const BASELINES = { passed: "Passes without these changes.", failed: "Fails without these changes." };
const PLANNED = { passed: "Passes on the unchanged code", failed: "Fails on the unchanged code" };
const DECISIONS = {
  pending: "Pending", approve: "Approves", "changes-requested": "Requests changes", invalid: "Unreadable reply",
};
const NOTE_KINDS = { finding: "Finding", interface: "Interface", blocker: "Blocker", question: "Question", message: "Message" };
const DELIVERIES = { queued: "Queued", undelivered: "Not delivered", unverified: "Delivery unconfirmed" };
const ENTRY_KINDS = { prompt: "Prompt", reply: "Reply", tool: "Tool", note: "Note", status: "Status" };

// Studio's words for refusals whose shared text speaks to the command line.
const REFUSALS = {
  "head-mismatch": "The results changed since they were shown. Check them again before applying.",
  "round-mismatch": "A round has run since these results were shown. Check them again before applying.",
  "write-mismatch": "The changes are not the ones shown. Check them again before applying.",
  "shutdown-active": "A run is still working or waiting for you. Let it finish or stop it first.",
  "shutdown-ready": "A run's changes still wait for you. Apply, recover or discard it first.",
  "shutdown-kept": "A run whose checks failed still keeps its changes, which cannot be applied. Discard it first.",
  "results-loading": "The saved results are still loading. Trying again shortly.",
  "answer-required": "Type your answer, or skip the question.",
};

const label = (table, key) => Object.hasOwn(table, key) ? table[key] : key;
const bytes = value => encoder.encode(value).byteLength;
const tidy = value => value.replace(/\r\n?/gu, "\n").replace(/\t/gu, "    ");
const plural = (count, word) => `${count} ${word}${count === 1 ? "" : "s"}`;

const BARE_WORD = /^[A-Za-z0-9_@%+=:,./-]+$/u;
// Inside double quotes a backslash only escapes these, so others stay as they are.
const ESCAPED = /["$`]|\\(?=[\\"$`]|$)/gu;

// One shell command line that bash reads back as exactly these arguments, quoted
// as command_text does in the terminal views.
export const commandText = argv => argv.map((arg, index) => {
  // Unquoted, a first word with "=" would be read as an assignment.
  if (BARE_WORD.test(arg) && (index > 0 || !arg.includes("="))) return arg;
  return arg.includes("'") ? `"${arg.replace(ESCAPED, "\\$&")}"` : `'${arg}'`;
}).join(" ");

// Which file and line a whole diff line stands for, counted as the coordinator
// counts them. A "diff --git" line stands for its whole file.
function placeOf(at, text) {
  if (at.oldLeft <= 0 && at.newLeft <= 0) {
    if (text.startsWith("diff --git a/")) {
      const both = text.slice("diff --git a/".length);
      at.path = both.slice(0, Math.floor((both.length - 3) / 2));  // "<path> b/<path>"
      return { path: at.path, side: "new", line: null };
    }
    const hunk = at.path === null ? null : HUNK.exec(text);
    if (hunk) {
      [at.old, at.new] = [Number(hunk[1]), Number(hunk[3])];
      [at.oldLeft, at.newLeft] = [Number(hunk[2] ?? 1), Number(hunk[4] ?? 1)];
    }
    return null;
  }
  const mark = text.slice(0, 1);
  const place = mark === "-" ? { path: at.path, side: "old", line: at.old } :
    mark === "+" || mark === " " ? { path: at.path, side: "new", line: at.new } : null;
  if (mark === "-" || mark === " ") [at.old, at.oldLeft] = [at.old + 1, at.oldLeft - 1];
  if (mark === "+" || mark === " ") [at.new, at.newLeft] = [at.new + 1, at.newLeft - 1];
  return place;
}

const spot = comment => JSON.stringify([comment.path, comment.side, comment.line]);
// A comment's place, as the command line writes it.
const commentPlace = ({ path, side, line }) => line === null ? path : `${path}:${side === "old" ? "old:" : ""}${line}`;
// A finding named as "r1:2", numbered from 1 within its review.
const findingText = (result, name) => {
  const [agent, number] = name.split(":");
  return result.reviews.find(review => review.agent_id === agent)?.findings[number - 1]?.text;
};

export function mountOrchestrator({ document, panel, tab, runLive, alive, listenerOptions }) {
  const win = document.defaultView;
  const find = name => panel.querySelector(`[data-orch-${name}]`);
  const ui = Object.fromEntries([
    "connection", "slots", "run-list", "goal", "goal-status", "ack", "notice", "notice-text", "connect",
    "feedback", "run", "eyebrow", "run-title", "run-summary", "run-usage", "run-confirm", "warnings", "stages",
    "plan", "plan-details", "plan-title", "plan-summary", "plan-tasks", "plan-checks", "plan-prepare", "plan-setup",
    "approve", "agents", "agent-rows", "notes", "note-list", "viewer", "viewer-title", "viewer-status",
    "viewer-body", "viewer-more", "viewer-close", "requests", "attention", "attention-title",
    "attention-text", "attention-open", "others", "agent", "agent-name", "agent-meta", "agent-task",
    "agent-changes-count", "agent-changes", "agent-transcript", "agent-message", "agent-stop",
    "agent-failure", "agent-retry", "dropped-box", "dropped-title", "dropped",
    "agent-confirm", "message", "results", "results-rows", "files-box", "files-count", "files",
    "conflicts-box", "conflicts-title", "conflicts", "flags-box", "flags-count", "flags", "checks-box", "checks",
    "reviews-box", "reviews", "apply", "ack-flags", "ack-replaced", "ack-findings", "unprotected", "ack-unprotected", "blockers", "diff", "apply-button",
    "apply-detail", "details-lost", "plan-hint", "apply-hint", "jump", "run-round", "round-box", "round-files", "moved",
    "said-box", "said-title", "said", "asked-box", "asked-title", "asked", "untested", "unused-box", "unused-title", "unused",
    "earlier-box", "earlier", "remote", "host", "host-commands",
    "unrestored-box", "unrestored-title", "unrestored", "unrestored-more",
  ].map(name => [name, find(name)]));
  const ROUNDS = ["fix", "move", "verify"];
  const actions = Object.fromEntries(["pause", "resume", "stop", ...ROUNDS, "recover", "discard", "delete"].map(
    name => [name, panel.querySelector(`[data-orch-act="${name}"]`)]));
  const goal = ui.goal.elements;
  const roleSelects = [goal.planner_model, goal.builder_model, goal.reviewer_model];

  // Controls and places the page's markup does not have.
  const choices = ui.goal.querySelector(".studio-orch-choices");
  const secondChoice = element("label", "Second reviewer ");
  const secondSelect = secondChoice.appendChild(element("select"));
  secondSelect.name = "reviewer2_model";
  secondSelect.append(new win.Option("Same as the first", ""));
  const secondNote = element("p", "", "studio-orch-muted");
  choices.querySelector("details").append(secondChoice, secondNote);
  const webNote = element("p", "", "studio-orch-warning");
  for (const [name, text] of [["reviewer_web", "Let reviewer 2 fetch web pages"], ["ask_first", "Ask me questions first"]]) {
    const choice = element("label");
    const box = element("input");
    box.type = "checkbox";
    box.name = name;
    choice.append(box, ` ${text}`);
    choices.append(choice);
  }
  choices.append(webNote);

  const revise = element("div", undefined, "studio-orch-revise");
  const reviseOpen = button("Ask for changes…");
  const reviseForm = element("form");
  const reviseText = element("textarea");
  reviseText.rows = 3;
  reviseText.maxLength = MESSAGE_BYTES;
  reviseText.setAttribute("aria-label", "What should the planner change?");
  reviseText.placeholder = "What should the planner change?";
  const reviseSend = element("button", "Send to the planner");
  reviseSend.type = "submit";
  reviseForm.append(reviseText, reviseSend);
  reviseForm.hidden = true;
  revise.append(reviseOpen, reviseForm);
  ui["plan-details"].append(revise);

  const repliesBox = element("div");
  const repliesTitle = element("h4");
  const repliesList = repliesBox.appendChild(element("ul", undefined, "studio-orch-report"));
  repliesList.setAttribute("data-orch-replies", "");
  repliesBox.prepend(repliesTitle);
  ui["flags-box"].parentElement.insertBefore(repliesBox, ui["flags-box"]);
  ui["replies-box"] = repliesBox;
  // Below the apply form, so that adding to it moves nothing that has to be read.
  const marksBox = element("div", undefined, "studio-orch-marks");
  marksBox.setAttribute("data-orch-marks", "");
  const marksList = element("ul", undefined, "studio-orch-report");
  marksBox.append(element("h4", "For the next fix round"), marksList,
    element("p", "They are sent when you start it with “Fix…”.", "studio-orch-muted"));
  marksBox.hidden = true;
  ui.results.append(marksBox);

  const commentHint = element("p", "Select a line to comment on it, or a file's “diff --git” line for the whole file.",
    "studio-orch-muted");
  const commentForm = element("form", undefined, "studio-orch-comment");
  commentForm.setAttribute("data-orch-comment", "");
  const commentAt = element("p", "", "studio-orch-muted");
  const commentText = element("input");  // a comment is one line
  commentText.type = "text";
  commentText.name = "comment";
  commentText.maxLength = COMMENT_BYTES;
  commentText.setAttribute("aria-label", "Comment");
  const commentAdd = element("button", "Add comment");
  commentAdd.type = "submit";
  const commentCancel = button("Cancel");
  const commentButtons = element("div", undefined, "studio-orch-buttons");
  commentButtons.append(commentAdd, commentCancel);
  commentForm.append(commentAt, commentText, commentButtons);
  commentHint.hidden = commentForm.hidden = true;
  ui.viewer.insertBefore(commentHint, ui["viewer-body"]);
  ui.viewer.insertBefore(commentForm, ui["viewer-more"]);

  const badge = tab.appendChild(element("span"));
  badge.className = "studio-orch-badge";
  badge.hidden = true;

  let opened = false;  // Factory was shown at least once
  let shown = false;
  let status = "loading", statusText = "";
  let view = null;  // the last read: snapshot, run, words, sandbox
  let saved = [];  // the runs a stopped coordinator left, listed by ID
  let workspace = "", coordinator = "";
  // Studio over SSH, as the host says: it follows and steers, and the rest waits
  // for that computer. The host refuses the rest whatever the page shows.
  let remote = false;
  // Over SSH no fix round starts here, so nothing is commented on or picked for one.
  const mayFix = current => !remote && (current?.offers ?? []).some(offer => offer.action === "fix");
  let selectedRun = "", selectedAgent = "";
  let epoch = 0, timer = null, reading = false, writing = false;
  let stale = true;  // no writes until a read made after the last write
  let lane = Promise.resolve();
  let catalog = null, catalogKey = "", catalogAt = 0;
  let viewer = null;
  let confirm = null;
  let unconfirmedStart = false, keepFeedback = false;
  let underway = null;  // {id, text}: a message true only while that run is applying
  let refocus = null, refocusRequest = false;
  let planShown = "", ackKey = "", messageKey = "";
  // Typed messages and replies, kept while their run cannot be shown.
  const drafts = new Map(), replies = new Map();
  const refusals = new Map();  // why an answer was not taken, shown on its question
  const revisions = new Map();  // run -> what is typed for its planner
  let reviseFor = "";
  const marks = new Map();  // run -> what was marked on one result for its next fix round
  const places = new WeakMap();  // diff line -> the file and line it stands for
  let picking = null;  // the line being commented on: {place, span}
  const guards = new Map();  // card -> what of it has been on screen, and since when it is still
  let guardTimer = null, guardFrame = 0;

  function element(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (className) node.className = className;
    return node;
  }

  function button(text, className) {
    const node = element("button", text, className);
    node.type = "button";
    return node;
  }

  function guardControl(node) {
    node.setAttribute("data-orch-guard", "");
    node.setAttribute("aria-disabled", "true");
    return node;
  }

  // Focus never lands on a control that allows, so a repeated key cannot use it.
  function instead(control) {
    return control.closest(".studio-orch-request")?.querySelector("h3") ??
      (control.closest("[data-orch-plan]") ? ui["plan-title"] :
        control.closest("[data-orch-results]") ? ui.results.querySelector("h3") : ui["run-title"]);
  }

  function setText(node, text) {
    if (node.textContent !== text) node.textContent = text;
  }

  // An unconfirmed outcome stays on screen when the rest of the data goes.
  function say(text, keep = false) {
    keepFeedback = keep;
    setText(ui.feedback, text);
  }

  function pill(node, text, tone) {
    setText(node, text);
    node.className = `studio-orch-pill studio-orch-${tone}`;
  }

  // Keeps each item's node, so focus and typed text survive a redraw.
  function reconcile(box, items, key, create, update) {
    const known = new Map(Array.from(box.children, node => [node.dataset.key, node]));
    const focused = box.contains(document.activeElement) ? document.activeElement : null;
    let cursor = box.firstElementChild;
    for (const item of items) {
      const id = String(key(item));
      let node = known.get(id);
      if (node) known.delete(id);
      else (node = create(item)).dataset.key = id;
      update(node, item);
      if (node === cursor) cursor = cursor.nextElementSibling;
      else box.insertBefore(node, cursor);
    }
    for (const node of known.values()) node.remove();
    if (focused && document.activeElement !== focused && focused.isConnected) {
      (focused.hasAttribute("data-orch-guard") ? instead(focused) : focused).focus({ preventScroll: true });
    }
  }

  const list = (box, values, create = value => element("li", value)) =>
    reconcile(box, values.map((value, index) => [index, value]), ([index, value]) => `${index}:${JSON.stringify(value)}`,
      ([, value]) => create(value), () => {});

  const online = () => alive() && !document.hidden && win.navigator.onLine !== false;
  const watching = () => online() && shown;
  const ready = () => status === "ready" && view !== null;
  const mayWrite = () => watching() && ready() && !writing && !stale;
  const snapshot = () => view?.snapshot;
  const run = () => view?.run && view.run.id === selectedRun ? view.run : null;
  const agentName = id => id === "you" ? "You" : id === "coordinator" ? "Coordinator" :
    id === "all" ? "All agents" : run()?.agents.find(agent => agent.id === id)?.name ?? label(NAMES, id);
  const modelName = model => catalog?.models.find(item => item.model === model)?.label || model;
  const atGoal = () => ui.goal.contains(document.activeElement);
  const fits = (action, payload) => bytes(JSON.stringify(
    { workspace_id: workspace, action, generation: snapshot()?.generation ?? "", payload })) <= REQUEST_BYTES;

  // ---- what is marked for a fix round ------------------------------------------

  // Dropped with the result it was marked on; a picked finding also once its text changed.
  function marked(current) {
    const head = current?.result?.head;
    if (!head) return null;
    let draft = marks.get(current.id);
    if (draft?.head !== head) marks.set(current.id, draft = { head, comments: [], findings: new Map(), restored: "" });
    for (const [name, text] of draft.findings) {
      if (findingText(current.result, name) !== text) draft.findings.delete(name);
    }
    return draft;
  }

  // A round that was not adopted gives back what was marked for it.
  function restoreMarks(current) {
    const draft = marked(current), result = current.result;
    const comments = result.unused_comments ?? [], picks = result.unused_findings ?? [];
    const unused = JSON.stringify([comments, picks]);
    if (stale || running(current) || draft.restored === unused) return;
    draft.restored = unused;
    if (draft.comments.length || draft.findings.size) return;
    draft.comments = comments.map(comment => ({ ...comment }));
    draft.findings = new Map(picks.map(pick => `${pick.agent_id}:${pick.number}`)
      .map(name => [name, findingText(result, name)]).filter(([, text]) => text !== undefined));
  }

  function fixParts(current) {
    const draft = marked(current), parts = {};
    if (draft?.comments.length) parts.comments = draft.comments;
    if (draft?.findings.size) {
      parts.findings = [...draft.findings.keys()].sort().map(name => {
        const [agent_id, number] = name.split(":");
        return { agent_id, number: Number(number) };
      });
    }
    return parts;
  }

  function fixSummary(current) {
    const { comments = [], findings = [] } = fixParts(current);
    const parts = [comments.length && plural(comments.length, "comment"),
      findings.length && plural(findings.length, "picked finding")].filter(Boolean);
    return parts.length ? `Sends ${parts.join(" and ")} with it.` : "";
  }

  const commentable = () => viewer?.kind === "orch_diff" && viewer.run_id === run()?.id &&
    viewer.head === run()?.result?.head && mayFix(run());

  function closeComment(restore = false) {
    const span = picking?.span;
    picking = null;
    commentForm.reset();
    commentForm.hidden = true;
    if (restore && span?.isConnected) span.focus();
  }

  function pickLine(span) {
    const place = places.get(span);
    if (!place || !commentable()) return;
    picking = { place, span };
    commentText.value = marked(run()).comments.find(comment => spot(comment) === spot(place))?.text ?? "";
    setText(commentAt, `Comment on ${place.path}, ${place.line === null ? "the whole file" :
      `line ${place.line}${place.side === "old" ? " (removed)" : ""}`}`);
    commentForm.hidden = false;
    commentText.focus();
  }

  // ---- transport ---------------------------------------------------------------

  // Studio admits one read of a kind at a time, so reads queue here.
  function ask(action, payload) {
    const text = JSON.stringify({
      workspace_id: workspace, action, generation: snapshot()?.generation ?? "", payload,
    });
    const next = lane.then(() => runLive(24, text, { wait: true }));
    lane = next.catch(() => {});
    return next;
  }

  function schedule(delay) {
    win.clearTimeout(timer);
    if (online() && opened && !reading && !writing) timer = win.setTimeout(poll, delay ?? (shown ? POLL_MS : BADGE_MS));
  }

  async function poll() {
    if (!online() || !opened || reading || writing) return;
    const ticket = epoch;
    let again = false;
    reading = true;
    try {
      const current = shown ? run() : null;
      const asked = shown ? selectedRun : "";
      const value = await ask("view", { run_id: asked, revision: current?.revision ?? -1 });
      if (ticket !== epoch || !online()) return;
      if (value !== null) {
        accept(value.orch);
        again = shown && ready() && selectedRun !== asked && selectedRun !== "";
      }
      if (shown && ready()) {
        await followCatalog(ticket);
        await followViewer(ticket);
      }
    } catch {
      if (ticket === epoch) lose("offline");
    } finally {
      reading = false;
      schedule(ticket !== epoch || again ? 0 : undefined);
    }
  }

  async function send(action, payload) {
    if (writing) return { status: "busy" };
    const generation = snapshot()?.generation ?? "";
    refocus = panel.contains(document.activeElement) ? document.activeElement : null;
    refocusRequest = ui.requests.contains(refocus);
    // Focus leaves a control that allows before the write: Firefox keeps it on a disabled button.
    if (refocus?.hasAttribute("data-orch-guard")) {
      refocus = instead(refocus);
      refocus.focus({ preventScroll: true });
    }
    writing = stale = true;
    epoch += 1;
    win.clearTimeout(timer);
    say("Sending…");
    render();
    try {
      const value = await runLive(25, JSON.stringify({ workspace_id: workspace, action, generation, payload }), { wait: true });
      if (value === null) return { status: "busy" };
      return value?.orch ?? { status: "unconfirmed" };
    } catch {
      return { status: "unconfirmed" };
    } finally {
      writing = false;
      schedule(0);
    }
  }

  const outcomes = {
    busy: "Studio is busy. Nothing was sent.",
    refused: "Factory refused that. Nothing changed.",
    unconfirmed: "Factory could not confirm that. It was not sent again. Check the run before trying again.",
    changed: "Factory restarted since this was shown. Nothing was sent.",
  };

  const why = result => Object.hasOwn(REFUSALS, result?.code ?? "") ? REFUSALS[result.code] :
    result?.message || label(outcomes, result?.status);

  async function act(action, payload, done = "") {
    if (!mayWrite()) return null;
    confirm = null;
    const result = await send(action, payload);
    say(result.status === "ok" ? done : why(result), result.status === "unconfirmed");
    // Apply and recover are only accepted here; the run shows when they end.
    underway = result.status === "ok" && ["orch_apply", "orch_recover"].includes(action) ?
      { id: payload.run_id, text: done } : null;
    render();
    return result;
  }

  // ---- state -------------------------------------------------------------------

  function closeViewer(restore = false) {
    const opener = viewer?.opener;
    viewer = null;
    ui["viewer-body"].replaceChildren();
    ui.viewer.hidden = true;
    closeComment();
    commentHint.hidden = true;
    if (restore && opener?.isConnected) opener.focus();
  }

  function forget() {
    closeViewer();
    confirm = null;
    catalog = null;
    ui.message.reset();
    ui.message.hidden = true;
    ui.apply.reset();
    messageKey = ackKey = planShown = reviseFor = "";
    reviseForm.reset();
    for (const box of [ui.requests, ui["agent-rows"], ui["note-list"]]) box.replaceChildren();
  }

  // Stale data goes; typed goals and choices stay. Reads repeat while there is
  // none, so messages and focus change only when something shown is taken away.
  function lose(next, text = "") {
    const shownData = view !== null;
    const held = shownData && ["run-list", "run", "plan", "agents", "notes", "viewer", "requests",
      "attention", "others", "agent", "results"].some(name => ui[name].contains(document.activeElement));
    status = next;
    statusText = text;
    view = null;
    if (next !== "stopped") saved = [];
    stale = true;
    if (shownData && !keepFeedback) say("");
    forget();
    render();
    if (held && watching()) tab.focus({ preventScroll: true });
  }

  function accept(data) {
    if (typeof data?.status !== "string") return lose("error", "Factory's answer could not be read.");
    workspace = typeof data.workspace_id === "string" ? data.workspace_id : workspace;
    if (typeof data.remote === "boolean") remote = data.remote;
    saved = data.status === "stopped" && Array.isArray(data.saved) ? data.saved : [];
    if (data.status !== "ready") return lose(data.status, data.message);
    const replaced = coordinator !== "" && coordinator !== data.snapshot.generation;
    if (replaced) {
      forget();
      replies.clear();  // a new coordinator numbers its questions again
      refusals.clear();
      if (!keepFeedback) say("");
    }
    coordinator = data.snapshot.generation;
    const rows = data.snapshot.runs;
    if (underway && rows.find(row => row.id === underway.id)?.state !== "applying") {
      if (ui.feedback.textContent === underway.text) say("");
      underway = null;
    }
    if (!rows.some(row => row.id === selectedRun)) {
      const next = shown ? GROUPS.flatMap(([group]) => rows.filter(row => row.group === group))[0]?.id ?? "" : "";
      if (next !== selectedRun) select(next);
    }
    const kept = !replaced && view?.run?.id === selectedRun;
    const fresh = data.run?.id === selectedRun ? data.run : null;
    view = {
      snapshot: data.snapshot,
      sandbox: data.sandbox,
      error: data.error ?? "",
      run: fresh ?? (kept && data.unchanged ? view.run : null),
      words: fresh ? data.words : kept ? view.words : null,
      form: data.form,
    };
    status = "ready";
    stale = false;
    render();
    restoreFocus();
  }

  // A write disables its button, or removes the card it was in.
  function restoreFocus() {
    if (!refocus || document.activeElement !== document.body) {
      refocus = null;
      return;
    }
    let target = refocus.isConnected && !refocus.disabled && !refocus.closest("[hidden]") ? refocus : null;
    if (!target && run()) target = (refocusRequest && ui.requests.querySelector("h3")) || ui["run-title"];
    target?.focus({ preventScroll: true });
    if (target) refocus = null;
  }

  function select(id) {
    selectedRun = RUN.test(id) ? id : "";
    selectedAgent = "";
    closeViewer();
    confirm = null;
    ui.message.hidden = true;
    ui.message.reset();
    messageKey = "";
    ui.requests.replaceChildren();
    ui["agent-rows"].replaceChildren();
    ui["note-list"].replaceChildren();
  }

  function choose(id) {
    if (id === selectedRun) return;
    select(id);
    say("");
    render();
    schedule(0);
  }

  // Listing the models starts an engine in the container, so only a user at the
  // goal form asks for it: looking at runs never does.
  async function followCatalog(ticket) {
    if (!atGoal()) return;
    const generation = snapshot().generation;
    const now = win.performance.now();
    if (catalog?.generation === generation && (catalog.state === "ready" ||
        (catalog.state === "failed" && now - catalogAt < CATALOG_RETRY_MS))) return;
    const value = await ask("orch_models", {});
    if (ticket !== epoch || !watching() || !ready() || value === null) return;
    catalogAt = now;
    catalog = value.orch?.status === "ok" ? { ...value.orch.data, generation } :
      { state: "failed", models: [], generation };
    render();
  }

  function mayStart() {
    return !remote && mayWrite() && !unconfirmedStart && snapshot().owner && !view.sandbox &&
      catalog?.state === "ready" && chosenModels() !== null;
  }

  function chosenModels() {
    const usable = new Set((catalog?.models ?? []).filter(item => item.supported).map(item => item.model));
    const [planner_model, builder_model, reviewer_model] = roleSelects.map(select => select.value || goal.model.value);
    const models = { planner_model, builder_model, reviewer_model };
    const second = goal.reviewer2_model.value;
    if (second && second !== reviewer_model) models.reviewer2_model = second;
    return Object.values(models).every(model => usable.has(model)) ? models : null;
  }

  async function start() {
    if (!mayStart()) return;
    const text = tidy(goal.goal.value);
    if (!text.trim() || bytes(text) > GOAL_BYTES) {
      say(text.trim() ? "Shorten the goal to 4,000 bytes or less." : "Describe what you want done.");
      goal.goal.focus();
      return;
    }
    const nonce = Array.from(win.crypto.getRandomValues(new Uint8Array(16)),
      byte => byte.toString(16).padStart(2, "0")).join("");
    const submitted = goal.goal.value;
    const result = await send("orch_start", {
      request_key: `${snapshot().generation}.${nonce}`, base: "HEAD", goal: text,
      approval: goal.approval.value, permissions: goal.permissions.value,
      max_agents: Number(goal.max_agents.value), ...chosenModels(),
      ...(goal.reviewer_web.checked ? { reviewer_web: true } : {}),
      ...(goal.ask_first.checked ? { ask_first: true } : {}),
    });
    if (result.status === "ok") {
      if (goal.goal.value === submitted) goal.goal.value = "";
      select(result.data.run_id);
      say(`Started run ${result.data.run_id}.`);
    } else {
      unconfirmedStart = result.status === "unconfirmed";
      say(unconfirmedStart ?
        "The start could not be confirmed. It was not sent again. Check the run list before starting another run." :
        why(result), unconfirmedStart);
    }
    render();
  }

  // ---- viewer: diff, check output and transcript -------------------------------

  function openViewer(kind, opener, detail) {
    const current = run();
    if (!current || !ready()) return;
    const titles = {
      orch_diff: "Combined diff", orch_output: `Output of ${detail.check}`,
      orch_transcript: `Transcript · ${agentName(detail.agent_id)}`,
    };
    viewer = { kind, opener, detail, run_id: current.id, head: current.result?.head ?? "",
      offset: kind === "orch_transcript" ? 1 : 0, loaded: false, busy: false };
    ui["viewer-body"].replaceChildren(kind === "orch_transcript" ? element("ol") : element("pre"));
    if (kind === "orch_diff") viewer.at = { path: null, old: 0, new: 0, oldLeft: 0, newLeft: 0 };
    closeComment();
    renderViewer();
    setText(ui["viewer-title"], titles[kind]);
    setText(ui["viewer-status"], "Loading…");
    ui["viewer-more"].hidden = true;
    ui.viewer.hidden = false;
    ui["viewer-title"].focus();
    void loadViewer(viewer).catch(() => { if (ready()) lose("offline"); });
  }

  async function loadViewer(target) {
    if (target.busy) return;
    target.busy = true;
    try {
      const value = await ask(target.kind, { run_id: target.run_id, ...target.detail, offset: target.offset });
      if (viewer !== target || !ready() || value === null) return;
      const result = value.orch;
      target.retry = result?.code === "results-loading";  // ask again on the next read
      if (result?.status !== "ok") {
        setText(ui["viewer-status"], result?.message || result?.code ? why(result) : "This could not be read.");
        return;
      }
      const { data } = result;
      if (target.kind !== "orch_transcript") appendText(target, data);
      else appendEntries(target, data);
      target.loaded = true;
    } finally {
      target.busy = false;
    }
  }

  function appendText(target, data) {
    if (target.kind === "orch_diff" && data.head !== target.head) {
      setText(ui["viewer-status"], "The changes were replaced. Open the diff again.");
      ui["viewer-body"].replaceChildren();
      ui["viewer-more"].hidden = true;
      return;
    }
    const box = ui["viewer-body"].firstElementChild;
    if (target.kind === "orch_diff") {
      // A page may end mid-line; the next one carries on in the same span.
      let open = box.lastElementChild?.dataset.open ? box.lastElementChild : null;
      const lines = data.text.split("\n");
      lines.forEach((line, index) => {
        const last = index === lines.length - 1;
        if (last && !line) return;
        const span = open ?? element("span");
        span.textContent += last ? line : `${line}\n`;
        const text = span.textContent;
        span.className = /^@@/u.test(text) ? "studio-orch-hunk" : /^\+(?!\+\+ )/u.test(text) ? "studio-orch-add" :
          /^-(?!-- )/u.test(text) ? "studio-orch-del" : "";
        if (last) span.dataset.open = "true";
        else delete span.dataset.open;
        if (!open) box.append(span);
        if (!last || data.next === null) noteLine(target, span);
        open = null;
      });
      renderViewer();
    } else {
      box.append(data.text);
    }
    target.offset = data.next ?? target.offset;
    ui["viewer-more"].hidden = data.next === null;
    setText(ui["viewer-status"], box.textContent ? "" : "Nothing to show.");
  }

  // One line in the diff takes the Tab key; arrows move between the others.
  function noteLine(target, span) {
    const place = placeOf(target.at, span.textContent.replace(/\n$/u, ""));
    if (!place || bytes(place.path) > PATH_BYTES) return;
    places.set(span, place);
    span.setAttribute("data-orch-line", "");
    span.tabIndex = target.at.focusable ? -1 : 0;
    target.at.focusable = true;
  }

  function renderViewer() {
    const may = commentable();
    ui["viewer-body"].dataset.comment = String(may);
    commentHint.hidden = !may;
    if (!may && !commentForm.hidden) closeComment();
    if (viewer?.kind !== "orch_diff") return;
    const taken = new Set(may ? marked(run()).comments.map(spot) : []);
    for (const span of ui["viewer-body"].firstElementChild.children) {
      span.classList.toggle("studio-orch-commented", places.has(span) && taken.has(spot(places.get(span))));
    }
  }

  function appendEntries(target, data) {
    const box = ui["viewer-body"].firstElementChild;
    const follow = ui["viewer-body"].scrollHeight - ui["viewer-body"].scrollTop - ui["viewer-body"].clientHeight < 40;
    for (const entry of data.entries) {
      if (entry.seq < target.offset) continue;
      const item = element("li");
      item.dataset.kind = entry.kind;
      item.append(element("span", label(ENTRY_KINDS, entry.kind), "studio-orch-pill"), element("p", entry.text));
      box.append(item);
      target.offset = entry.seq + 1;
    }
    while (box.childElementCount > ENTRIES_SHOWN) box.firstElementChild.remove();
    setText(ui["viewer-status"], box.childElementCount ? "" : "No transcript yet. It is kept only while Factory runs.");
    if (follow && target.loaded) ui["viewer-body"].scrollTop = ui["viewer-body"].scrollHeight;
  }

  async function followViewer(ticket) {
    // A transcript grows without the run changing, so it is tailed on each read.
    if (ticket === epoch && (viewer?.kind === "orch_transcript" || viewer?.retry)) await loadViewer(viewer);
  }

  // ---- drawing -----------------------------------------------------------------

  function renderHeader() {
    const names = { loading: "Connecting…", ready: "● Connected", stopped: "Not running", offline: "Offline" };
    pill(ui.connection, names[status] ?? "Unavailable", status === "ready" ? "ok" : "quiet");
    ui.slots.hidden = !ready();
    if (ready()) pill(ui.slots, `${snapshot().slots.used} of ${snapshot().slots.total} agent slots in use`, "info");
    const count = ready() ? snapshot().attention : saved.filter(row => row.group === "needs_you").length;
    badge.hidden = count === 0;
    setText(badge, count ? String(count) : "");
    badge.title = count ? `${plural(count, "run")} need${count === 1 ? "s" : ""} you` : "";
  }

  function renderRuns() {
    const rows = ready() ? snapshot().runs : saved;
    const groups = GROUPS.map(([id, name]) => ({ id, name, rows: rows.filter(row => row.group === id) }))
      .filter(group => group.rows.length);
    if (!groups.length) {
      groups.push({ id: "none", rows: [],
        name: ready() ? "No runs yet" : status === "stopped" ? "No saved runs" : "Nothing to show" });
    }
    reconcile(ui["run-list"], groups, group => group.id, () => {
      const node = element("section");
      node.append(element("h4"), element("ul"));
      return node;
    }, (node, group) => {
      setText(node.firstElementChild, group.rows.length ? `${group.name} · ${group.rows.length}` : group.name);
      reconcile(node.lastElementChild, group.rows, row => row.id, row => {
        const item = element("li");
        const open = button("");
        open.append(element("strong"), element("span"));
        open.addEventListener("click", event => { if (event.isTrusted) choose(row.id); }, listenerOptions);
        item.append(open);
        return item;
      }, (item, row) => {
        const open = item.firstElementChild;
        setText(open.firstElementChild, row.title || row.id);
        setText(open.lastElementChild, row.summary || label(RUN_STATES, row.state));
        if (row.id === selectedRun) open.setAttribute("aria-current", "true");
        else open.removeAttribute("aria-current");
      });
    });
  }

  function renderGoal() {
    const models = catalog?.state === "ready" ? catalog.models : [];
    const key = JSON.stringify(models);
    if (catalog?.state === "ready" && key !== catalogKey) {
      catalogKey = key;
      for (const select of [goal.model, ...roleSelects, goal.reviewer2_model]) {
        const chosen = select.value;
        const blank = select === goal.model ? "Choose a model" :
          select === goal.reviewer2_model ? "Same as the first" : "Same as Model";
        select.replaceChildren(new win.Option(blank, ""),
          ...models.map(item => {
            const option = new win.Option(`${item.label || item.model}${item.supported ? "" : " (not usable)"}`, item.model);
            option.disabled = !item.supported;
            return option;
          }));
        select.value = models.some(item => item.model === chosen && item.supported) ? chosen : "";
      }
    }
    ui.goal.hidden = remote;
    ui.remote.hidden = !remote;
    ui.ack.hidden = !unconfirmedStart;
    ui.goal.querySelector("button[type=submit]").disabled = !mayStart();
    let hint = "";
    if (unconfirmedStart) hint = "A start was not confirmed. Check the run list first.";
    else if (status === "stopped") hint = "Start Factory to choose a model. Your goal is kept.";
    else if (!ready()) hint = "";
    else if (!snapshot().owner) hint = "Open the workspace with oc-box start before starting a run.";
    else if (catalog === null || catalog.state === "loading") {
      hint = atGoal() ? "Loading models…" : "Models load when you use this form.";
    }
    else if (catalog.state === "failed") hint = "Factory could not list the workspace's models.";
    else if (!models.some(item => item.supported)) hint = "No enabled model can be used by Factory.";
    else if (!chosenModels()) hint = "Choose a model to start.";
    else if (goal.approval.value === "ask") hint = "You approve the plan before agents start.";
    else hint = "Agents start as soon as the plan is made.";
    setText(ui["goal-status"], hint);
    setText(secondNote, goal.reviewer2_model.value ? view?.form?.reviewer2 ?? "" : "");
    setText(webNote, goal.reviewer_web.checked ? view?.form?.reviewer_web ?? "" : "");
  }

  function renderNotice() {
    let text = "";
    if (status === "stopped") {
      text = "Factory is not running for this workspace.";
      if (remote) text += " Start it on the computer that runs oc-box.";
      else if (saved.some(row => row.id === selectedRun)) text += ` Start Factory to open ${selectedRun}.`;
      else if (saved.length) text += " Its saved runs are listed; start Factory to open one.";
      if (statusText) text += ` ${statusText}`;
    }
    else if (status === "offline") text = "Studio cannot reach Factory. Runs are hidden until it can.";
    else if (status === "orch-unsupported") {
      text = statusText || "This Factory coordinator cannot run the orchestrator. Stop it and start Factory again.";
    } else if (status !== "ready" && status !== "loading") text = statusText || "Factory could not be read.";
    else if (ready()) text = view.sandbox || view.error;
    ui.notice.hidden = !text;
    setText(ui["notice-text"], text);
    ui.connect.hidden = status !== "stopped" || remote;
    ui.connect.disabled = writing || !watching();
  }

  function renderConfirm(box, target) {
    const wanted = confirm?.box === target ? confirm : null;
    box.hidden = !wanted;
    if (!wanted) {
      box.replaceChildren();
      return;
    }
    reconcile(box, [wanted], item => `${item.action}:${item.payload.agent_id ?? ""}`, item => {
      const row = element("div");
      const yes = guardControl(
        button(item.yes, ["orch_recover", "orch_retry_agent", "orch_fix", "orch_move", "orch_verify"].includes(item.action) ?
          "studio-orch-primary" : "studio-orch-danger"));
      const no = button(item.no);
      let message = null;
      if (item.message) {
        message = element("textarea");
        message.rows = 2;
        message.maxLength = MESSAGE_BYTES;
        message.setAttribute("aria-label", item.message);
        message.placeholder = item.message;
        message.value = item.initial ?? "";
      }
      yes.addEventListener("click", event => {
        if (!event.isTrusted) return;
        if (!message) return void act(item.action, item.payload, item.done);
        const text = tidy(message.value);
        const extra = item.extra?.() ?? {};
        if (item.required && !text.trim() && !Object.keys(extra).length) return say("Say what to change first.");
        if (bytes(text) > MESSAGE_BYTES) return say("Shorten the message to 2,000 bytes or less.");
        const payload = { ...item.payload, ...extra, message: text };
        if (!fits(item.action, payload)) return say("That is too much to send at once. Shorten or remove a comment.");
        void act(item.action, payload, item.done).then(result => { if (result?.status === "ok") item.sent?.(); });
      }, listenerOptions);
      no.addEventListener("click", event => {
        if (!event.isTrusted) return;
        confirm = null;
        render();
        item.opener.focus();
      }, listenerOptions);
      row.append(element("p", item.text), ...(item.summary ? [element("p", "", "studio-orch-muted")] : []),
        ...(message ? [message] : []), yes, no);
      return row;
    }, (row, item) => {
      if (item.summary) setText(row.children[1], item.summary());
      for (const node of row.querySelectorAll("button")) node.disabled = !mayWrite();
    });
  }

  function askConfirm(value) {
    confirm = value;
    render();
    (value.box === "run" ? ui["run-confirm"] : ui["agent-confirm"]).querySelector("button:last-child")?.focus();
  }

  const running = current => Boolean(current.round) && current.round.outcome === null;
  const offers = (current, kind) => (current.offers ?? []).some(offer => offer.action === kind);
  const discards = current => current.recoverable !== true && (current.state === "ready" ||
    (FINISHED.includes(current.state) && Boolean(current.result || view.words.kept) &&
      !["applied", "discarded"].includes(current.state)));

  // The commands a remote launch leaves to the computer, for the run shown.
  function hostCommands(current) {
    const on = workspace ? ` --workspace ${workspace}` : "";
    const command = (action, rest = "") => `oc-box factory ${action} ${current.id}${rest}${on}`;
    const commands = [];
    const result = current.result;
    const applies = current.state === "ready" && result?.apply.allowed === true;
    // What has to be confirmed is confirmed there, where it is read again.
    const confirms = applies && result.apply.needs.length > 0;
    if (applies && !confirms) {
      commands.push(["Apply to your checkout:", command("apply",
        ` --head ${result.head}${current.round ? ` --round ${current.round.number}` : ""}`)]);
    }
    if (current.recoverable === true) commands.push(["Recover the unfinished apply:", command("recover")]);
    if (discards(current)) commands.push(["Discard the results:", command("discard")]);
    const listed = [
      ...(confirms ? ["apply it, which needs something confirmed first"] : []),
      ...(current.state === "awaiting_plan" ? ["ask for changes to the plan"] : []),
      ...(["retry", ...ROUNDS].some(kind => offers(current, kind)) ? ["start more agent work"] : []),
    ];
    // One entry, as the list is keyed by its command.
    if (listed.length) {
      commands[confirms ? "unshift" : "push"]([`To ${listed.join(", or to ")}: this lists the commands.`, command("show")]);
    }
    return commands;
  }

  function renderRun() {
    const current = run();
    ui.run.hidden = !current;
    if (!current) return;
    const words = view.words;
    const eyebrow = ["Run", label(RUN_STATES, current.state), current.paused ? "Paused" : "",
      current.permissions === "auto" ? "Auto permissions" : "Asks before commands"];
    setText(ui.eyebrow, eyebrow.filter(Boolean).join(" · "));
    setText(ui["run-title"], current.title || current.id);
    let summary = current.plan?.summary ?? "";
    if (current.state === "awaiting_plan") summary += " Read the plan, then approve it.";
    if (current.state === "applied") summary = "Applied to your checkout as uncommitted changes.";
    else if (words.kept) summary = `${words.reason}. ${words.kept}`;
    else if (["failed", "stopped", "uncertain"].includes(current.state)) summary = words.reason || current.summary;
    else if (current.state !== "discarded") summary += " Your checkout is unchanged until you apply.";
    setText(ui["run-summary"], summary.trim());
    ui["run-usage"].hidden = !current.usage;
    setText(ui["run-usage"], current.usage ? `Used: ${current.usage.text}` : "");
    ui["run-round"].hidden = !current.round;
    setText(ui["run-round"], current.round?.text ?? "");
    const finished = FINISHED.includes(current.state);
    // A write into the checkout cannot be paused or stopped.
    const active = !finished && !["ready", "applying"].includes(current.state);
    actions.pause.hidden = !active || current.paused;
    actions.resume.hidden = !active || !current.paused;
    actions.stop.hidden = !active;
    setText(actions.stop, running(current) ? "Stop round" : "Stop run");
    for (const kind of ROUNDS) actions[kind].hidden = remote || !offers(current, kind);
    actions.recover.hidden = remote || current.recoverable !== true;
    actions.discard.hidden = remote || !discards(current);
    actions.delete.hidden = remote || !words.delete;
    for (const node of Object.values(actions)) node.disabled = !mayWrite();
    actions.recover.disabled ||= !snapshot().owner;  // it writes into the checkout
    // A deletion is confirmed for what it was said to lose.
    if (confirm?.action === "orch_delete" && confirm.lost !== words.delete) {
      confirm = null;
      say("The run changed. Nothing was removed.");
    }
    if (confirm?.box === "run" && confirm.opener.hidden) confirm = null;
    // A round's confirmation names the result and the round it was shown for.
    if (ROUNDS.some(kind => confirm?.action === `orch_${kind}`) && (confirm.payload.head !== current.result?.head ||
        confirm.payload.round !== (current.round?.number ?? 0) + 1)) confirm = null;
    renderConfirm(ui["run-confirm"], "run");
    list(ui.warnings, [...words.warnings,
      ...(current.truncated ? ["Some older detail was left out to keep this view small."] : [])]);
    reconcile(ui.stages, current.stages, stage => stage.id, () => {
      const item = element("li");
      item.append(element("strong"), element("span"));
      return item;
    }, (item, stage) => {
      item.dataset.state = stage.state;
      if (stage.state === "active") item.setAttribute("aria-current", "step");
      else item.removeAttribute("aria-current");
      setText(item.firstElementChild, label(STAGES, stage.id));
      const state = label(STAGE_STATES, stage.state);
      // Once combining and verifying are done, their text is leftover progress.
      const detail = stage.state === "done" && ["combine", "verify"].includes(stage.id) ? "" : stage.detail;
      setText(item.lastElementChild, stage.state === "done" || stage.state === "failed" ?
        [state, detail].filter(Boolean).join(" · ") : detail || state);
    });
  }

  function renderPlan() {
    const current = run(), plan = current?.plan;
    ui.plan.hidden = !plan;
    if (!plan) return;
    const waiting = current.state === "awaiting_plan";
    const key = `${current.id}/${plan.revision}/${waiting}`;
    if (key !== planShown) {
      planShown = key;
      ui["plan-details"].open = waiting;
    }
    setText(ui["plan-title"], `Plan · ${plural(plan.tasks.length, "task")} · ${plural(plan.checks.length, "check")}`);
    setText(ui["plan-summary"], plan.summary);
    list(ui["plan-tasks"], plan.tasks, task => {
      const item = element("li");
      item.append(element("strong", task.name), element("p", task.goal));
      if (task.paths.length) item.append(element("code", task.paths.join("  ")));
      return item;
    });
    const dropped = (plan.dropped ?? []).map(check => ({ dropped: check }));
    list(ui["plan-checks"], [...(plan.checks.length ? plan.checks : [null]), ...dropped], check => {
      const item = element("li");
      if (check?.dropped) {
        item.append(element("p", `${view.words.check_dropped}: ${check.dropped.name}`, "studio-orch-warning"),
          element("code", commandText(check.dropped.argv)));
        return item;
      }
      if (!check) item.textContent = "No checks: the result will not be tested.";
      else item.append(element("strong", checkName(check)), element("code", commandText(check.argv)));
      const tried = PLANNED[check?.baseline];
      if (tried) {
        const tone = check.baseline === "passed" ? "ok" : "warn";
        item.append(" ", element("span", tried, `studio-orch-pill studio-orch-${tone}`));
      }
      if (check?.replaced) {
        const before = element("p", `${view.words.check_replaced}: `, "studio-orch-warning");
        before.append(element("code", commandText(check.replaced)));
        item.append(before);
      }
      if (check?.restored) item.append(element("p", view.words.check_restored, "studio-orch-warning"));
      if (check?.required && check.baseline === "failed") {
        item.append(element("p", view.words.required_fails, "studio-orch-warning"));
      }
      return item;
    });
    list(ui["plan-prepare"], plan.prepare.map(commandText), command => {
      const item = element("li");
      item.append("Installs dependencies first, from package registries only: ", element("code", command));
      return item;
    });
    list(ui["plan-setup"], view.words.setup, ([title, lines, warning]) => {
      const item = element("li");
      item.append(element("strong", title), ...lines.map(line => element("p", line)));
      if (warning) item.append(element("p", warning, "studio-orch-warning"));
      return item;
    });
    ui.approve.hidden = !waiting;
    ui.approve.disabled = !mayWrite();
    revise.hidden = remote || !waiting;
    const typing = waiting ? current.id : "";
    if (reviseFor !== typing) {
      reviseFor = typing;
      reviseText.value = revisions.get(typing) ?? "";
      reviseForm.hidden = !reviseText.value;
    }
    reviseOpen.setAttribute("aria-expanded", String(!reviseForm.hidden));
    reviseSend.disabled = !mayWrite();
  }

  // The user's own checks are marked.
  const checkName = check => check.required ? `${check.name} (${view.words.required})` : check.name;

  function renderAgents() {
    const current = run(), agents = current?.agents ?? [];
    ui.agents.hidden = !agents.length;
    if (!agents.some(agent => agent.id === selectedAgent)) {
      selectedAgent = (agents.find(agent => agent.group === "needs_you") ??
        agents.find(agent => agent.role === "builder" && !AGENT_ENDED.includes(agent.state) && agent.state !== "queued") ??
        agents.find(agent => !AGENT_ENDED.includes(agent.state)) ?? agents[0])?.id ?? "";
    }
    reconcile(ui["agent-rows"], agents, agent => agent.id, agent => {
      const row = element("tr");
      const name = element("th");
      name.scope = "row";
      const open = button("");
      open.append(element("strong"), element("small"));
      name.append(open);
      row.append(name, element("td"), element("td"), element("td"));
      row.cells[1].append(element("span"), element("small"));
      row.cells[2].append(element("span"));
      row.addEventListener("click", event => {
        if (!event.isTrusted || selectedAgent === agent.id) return;
        selectedAgent = agent.id;
        confirm = null;
        render();
      }, listenerOptions);
      return row;
    }, (row, agent) => {
      const open = row.cells[0].firstElementChild;
      setText(open.firstElementChild, agent.name);
      setText(open.lastElementChild, agent.name === label(ROLES, agent.role) ? "" : label(ROLES, agent.role));
      open.setAttribute("aria-pressed", String(agent.id === selectedAgent));
      setText(row.cells[1].firstElementChild, modelName(agent.model));
      setText(row.cells[1].lastElementChild, agent.usage?.text ?? "");
      const tones = { needs_you: "warn", working: agent.state === "queued" ? "quiet" : "info", done: "ok", failed: "bad" };
      pill(row.cells[2].firstElementChild, agent.group === "needs_you" ? "Needs you" : label(AGENT_STATES, agent.state),
        tones[agent.group]);
      setText(row.cells[3], agent.latest);
      row.classList.toggle("studio-orch-selected", agent.id === selectedAgent);
    });
  }

  function renderAgent() {
    const current = run();
    const agent = current?.agents.find(item => item.id === selectedAgent);
    ui.agent.hidden = !agent;
    if (!agent) return;
    setText(ui["agent-name"], agent.name);
    setText(ui["agent-meta"], `${label(ROLES, agent.role)} · ${modelName(agent.model)}`);
    setText(ui["agent-task"], agent.task);
    ui["agent-changes"].parentElement.hidden = agent.role !== "builder";
    setText(ui["agent-changes-count"], plural(agent.changes_total, "file"));
    const more = agent.changes_total - agent.changes.length;
    list(ui["agent-changes"], [...agent.changes, ...(more > 0 ? [{ more }] : [])], fileItem);
    const builder = agent.role === "builder";
    const live = builder && !AGENT_ENDED.includes(agent.state) && !FINISHED.includes(current.state) &&
      current.state !== "ready";
    // For a failed agent, exactly what the coordinator offers.
    const offered = action => (current.offers ?? []).some(offer => offer.action === action && offer.agent_id === agent.id);
    const retry = offered("retry"), drop = offered("drop");
    const failure = agent.failure;
    ui["agent-failure"].hidden = !failure;
    setText(ui["agent-failure"], failure ?
      `Failed (attempt ${agent.attempt} of ${view.words.attempts}): ${failure.text} ${failure.no_retry}`.trim() : "");
    ui["agent-message"].hidden = !builder;
    ui["agent-stop"].hidden = !builder || Boolean(failure) && !drop || running(current);
    setText(ui["agent-stop"], drop ? "Drop task" : "Stop");
    ui["agent-retry"].hidden = remote || !retry;
    ui["agent-retry"].disabled = !mayWrite();
    ui["agent-message"].disabled = !live;
    ui["agent-stop"].disabled = !(live || drop) || !mayWrite();
    if (confirm?.box === "agent" && (confirm.payload.agent_id !== agent.id ||
        !(confirm.action === "orch_retry_agent" ? retry && !remote : live || drop))) confirm = null;
    const key = `${current.id}/${agent.id}`;
    if (key !== messageKey) {
      messageKey = key;
      ui.message.elements.text.value = drafts.get(key) ?? "";
      ui.message.hidden = !drafts.get(key);
    }
    if (!live) ui.message.hidden = true;
    ui["agent-message"].setAttribute("aria-expanded", String(!ui.message.hidden));
    ui.message.querySelector("button").disabled = !mayWrite();
    renderConfirm(ui["agent-confirm"], "agent");
  }

  function fileItem(file) {
    const item = element("li");
    if (file.more) {
      item.textContent = `and ${plural(file.more, "more file")}`;
      return item;
    }
    const counts = element("span", "", "studio-orch-counts");
    if (file.added === null) counts.textContent = "binary";
    else {
      counts.append(element("span", `+${file.added}`, "studio-orch-add"));
      if (file.removed) counts.append(" ", element("span", `−${file.removed}`, "studio-orch-del"));
    }
    item.append(element("code", file.status ? `${file.status}  ${file.path}` : file.path), counts);
    return item;
  }

  function requestCard(current, request) {
    const draft = `${current.id}/${request.id}`;
    const card = element("section", undefined, "studio-orch-card studio-orch-request");
    const id = `studio-orch-request-${request.id}`;
    card.setAttribute("aria-labelledby", id);
    const title = element("h3");
    title.id = id;
    title.tabIndex = -1;
    const network = request.kind === "network";
    const sought = request.kind === "package" || request.kind === "service";
    const once = guardControl(button(sought ? "Approve" :
      network ? "Allow for this agent" : "Allow once", "studio-orch-primary"));
    const all = guardControl(button("Allow for this run"));
    const deny = guardControl(button("Deny", "studio-orch-danger"));
    const reply = button("Reply…");
    const row = element("div", undefined, "studio-orch-buttons");
    row.append(once, all, deny, reply);
    const form = element("form");
    const text = element("textarea");
    text.rows = 2;
    text.maxLength = ANSWER_BYTES;
    text.setAttribute("aria-label", "Reply to the agent");
    text.value = replies.get(draft) ?? "";
    text.addEventListener("input", () => replies.set(draft, text.value), listenerOptions);
    form.hidden = !text.value;
    reply.setAttribute("aria-expanded", String(!form.hidden));
    const sendReply = guardControl(element("button", "Send reply and deny"));
    sendReply.type = "submit";
    form.append(text, sendReply);
    const refusal = element("p", "", "studio-orch-warning");
    refusal.setAttribute("role", "alert");
    card.append(element("p", "Needs you", "studio-orch-eyebrow"), title,
      element("div", undefined, "studio-orch-subjects"), element("p", "", "studio-orch-asked"),
      element("div", undefined, "studio-orch-patterns"), element("p", "", "studio-orch-warning"),
      element("p", "", "studio-orch-muted"), refusal, row, form,
      element("p", "Scroll through the whole request to allow it.", "studio-orch-read-hint"));
    const answer = (choice, message) => answerRequest(current.id, request.id, choice, message);
    for (const [node, choice] of [[once, "once"], [all, "run"], [deny, "deny"]]) {
      node.addEventListener("click", event => { if (event.isTrusted) void answer(choice); }, listenerOptions);
    }
    const toggle = open => {
      form.hidden = !open;
      reply.setAttribute("aria-expanded", String(open));
      (open ? text : reply).focus();
    };
    reply.addEventListener("click", event => { if (event.isTrusted) toggle(form.hidden); }, listenerOptions);
    form.addEventListener("keydown", event => { if (event.key === "Escape") toggle(false); }, listenerOptions);
    form.addEventListener("submit", event => {
      event.preventDefault();
      if (!event.isTrusted || sendReply.getAttribute("aria-disabled") !== "false") return;
      const message = tidy(text.value);
      if (bytes(message) > ANSWER_BYTES) say("Shorten the reply to 1,000 bytes or less.");
      else void answer("deny", message);
    }, listenerOptions);
    return card;
  }

  async function answerRequest(run_id, request_id, choice, message = "") {
    const draft = `${run_id}/${request_id}`;
    refusals.delete(draft);
    const result = await act("orch_answer", { run_id, request_id, answer: choice, message });
    if (result && result.status !== "ok") {
      refusals.set(draft, why(result));
      render();
    }
  }

  // The planner's question, shown whole. Neither answer allows anything.
  function questionCard(current, request) {
    const draft = `${current.id}/${request.id}`;
    const card = element("section", undefined, "studio-orch-card studio-orch-request");
    card.dataset.kind = "question";
    const id = `studio-orch-request-${request.id}`;
    card.setAttribute("aria-labelledby", id);
    const title = element("h3");
    title.id = id;
    title.tabIndex = -1;
    const form = element("form");
    const text = element("textarea");
    text.rows = 3;
    text.maxLength = ANSWER_BYTES;
    text.setAttribute("aria-label", "Your answer");
    text.value = replies.get(draft) ?? "";
    text.addEventListener("input", () => replies.set(draft, text.value), listenerOptions);
    const send = guardControl(element("button", "Answer", "studio-orch-primary"));
    send.type = "submit";
    const skip = guardControl(button("Skip"));
    const row = element("div", undefined, "studio-orch-buttons");
    row.append(send, skip);
    form.append(text, row);
    const refusal = element("p", "", "studio-orch-warning");
    refusal.setAttribute("role", "alert");
    card.append(element("p", "Needs you", "studio-orch-eyebrow"), title, element("p", "", "studio-orch-asked"),
      refusal, form, element("p", "The planner waits until you answer or skip.", "studio-orch-muted"));
    form.addEventListener("submit", event => {
      event.preventDefault();
      if (!event.isTrusted || send.getAttribute("aria-disabled") !== "false") return;
      const message = tidy(text.value);
      if (!message.trim()) say("Type your answer first, or skip the question.");
      else if (bytes(message) > ANSWER_BYTES) say("Shorten the answer to 1,000 bytes or less.");
      else void answerRequest(current.id, request.id, "once", message);
    }, listenerOptions);
    skip.addEventListener("click", event => {
      if (event.isTrusted) void answerRequest(current.id, request.id, "deny");
    }, listenerOptions);
    return card;
  }

  function updateQuestion(card, request) {
    const [, title, asked, refusal, form] = card.children;
    setText(title, `${agentName(request.agent_id)} asks you a question`);
    setText(asked, request.message);
    setText(refusal, refusals.get(card.dataset.key) ?? "");
    const [send, skip] = form.lastElementChild.children;
    send.hidden = !view.words.answers?.[request.id]?.includes("once");
    send.disabled = skip.disabled = !mayWrite();
  }

  function renderRequests() {
    const current = run();
    const items = current?.requests ?? [];
    const focused = ui.requests.contains(document.activeElement);
    reconcile(ui.requests, items, request => `${current.id}/${request.id}`,
      request => request.kind === "question" ? questionCard(current, request) : requestCard(current, request),
      (card, request) => {
        if (request.kind === "question") return updateQuestion(card, request);
        const [, title, subjects, asked, patterns, warning, hold, refusal, buttons] = card.children;
        const network = request.kind === "network";
        // Only what the coordinator says can be allowed; unknown means deny.
        const answers = view.words.answers?.[request.id] ?? ["deny"];
        const sought = view.words.asked?.[request.id];
        // Over SSH "for this run" is never offered, which says nothing about the request.
        const limited = !sought && (!answers.includes("once") || !remote && !answers.includes("run"));
        const [once, all] = buttons.children;
        once.hidden = !answers.includes("once");
        all.hidden = !answers.includes("run");
        const who = `${agentName(request.agent_id)} agent`;
        setText(title, network ? `${who} wants to reach a website` : sought ? `${who} ${sought.title}` :
          ["bash", "shell"].includes(request.action) ? `${who} asks to run` : `${who} asks: ${request.action}`);
        // Commands and patterns appear whole: what is offered must all be readable.
        list(subjects, (network ? [request.host] : request.resources).filter(Boolean),
          value => element("pre", value));
        setText(asked, sought ? `Reason: ${request.message}` : request.message);
        asked.hidden = !request.message;
        asked.classList.toggle("studio-orch-warning", limited);
        const shownPatterns = network ? [] : request.patterns;
        list(patterns, !answers.includes("run") ? [] : [
          network ? "“For this run” lets every builder in this run reach this site." :
            shownPatterns.length ? "“Allow for this run” covers every agent in this run, for:" :
              "“Allow for this run” covers the same request from every agent in this run.",
          ...shownPatterns.map(value => ({ value })),
        ], value => typeof value === "string" ? element("p", value) : element("code", value.value));
        setText(refusal, refusals.get(card.dataset.key) ?? "");
        setText(warning, network ? view.words.network : sought?.warning ?? "");
        warning.hidden = !network && !sought?.warning;
        setText(hold, view.words.deny_only?.[request.id] ?? (request.held ? "The agent waits until you answer." :
          "The connection was already refused. If you allow it, the agent is told to retry."));
        for (const node of [...buttons.children, card.querySelector("form button")]) {
          node.disabled = !mayWrite();
        }
        buttons.lastElementChild.disabled = false;
      });
    if (focused && !ui.requests.contains(document.activeElement) && !writing) {
      (ui.requests.querySelector("h3") ?? ui["run-title"]).focus({ preventScroll: true });
    }
  }

  // After a restart, a ready run's saved results are read again before they show.
  const loading = current => (current.state === "ready" || Boolean(view.words.kept)) && !current.result;

  function renderAttention() {
    const current = run();
    const waiting = current && !current.requests.length &&
      (["awaiting_plan", "ready"].includes(current.state) || current.recoverable === true);
    ui.attention.hidden = !waiting;
    if (waiting) {
      const [title, text, open] = current.recoverable === true ?
        ["Recover the unfinished apply",
          "An earlier apply did not finish in your checkout. Recover it before this run can be discarded." +
            (remote ? " Recover it on the computer that runs oc-box." : ""),
          remote ? "Show the command" : "Go to recovery"] :
        current.state === "awaiting_plan" ? ["Approve the plan", "No agent builds until you approve.", "Go to plan"] :
          loading(current) ? ["Loading the saved results", snapshot().owner ? "The changes appear here shortly." :
            "Open the workspace with oc-box start to load them.", ""] :
            ["Review the changes", remote ? "Apply or discard them on the computer that runs oc-box." :
              "Apply them to your checkout, or discard them.", "Go to results"];
      setText(ui["attention-title"], title);
      setText(ui["attention-text"], text);
      setText(ui["attention-open"], open);
      ui["attention-open"].hidden = !open;
    }
    const others = ready() ? snapshot().runs.filter(row => row.group === "needs_you" && row.id !== selectedRun) : [];
    ui.others.hidden = !others.length;
    reconcile(ui.others.lastElementChild, others, row => row.id, row => {
      const item = element("li");
      const open = button("");
      open.addEventListener("click", event => {
        if (!event.isTrusted) return;
        choose(row.id);
        ui["run-list"].querySelector("[aria-current]")?.focus();
      }, listenerOptions);
      item.append(open);
      return item;
    }, (item, row) => setText(item.firstElementChild, row.title || row.id));
  }

  function renderNotes() {
    const current = run(), notes = current?.notes ?? [];
    ui.notes.hidden = !current;
    reconcile(ui["note-list"], notes.length ? notes : [null], note => note ? note.seq : "none", note => {
      const item = element("li");
      if (!note) item.textContent = "No notes in this run.";
      else {
        const time = element("time", new Date(note.time * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }));
        time.dateTime = new Date(note.time * 1000).toISOString();
        item.append(time, element("strong"), element("span"), element("p"), element("small"));
      }
      return item;
    }, (item, note) => {
      if (!note) return;
      const [, route, kind, text, delivery] = item.children;
      setText(text, note.text);
      setText(route, `${agentName(note.from)} → ${note.to === "coordinator" ? "coordinator" : agentName(note.to)}`);
      pill(kind, label(NOTE_KINDS, note.kind),
        { interface: "warn", blocker: "bad", question: "warn", message: "info" }[note.kind] ?? "quiet");
      setText(delivery, DELIVERIES[note.delivery] ?? "");
    });
  }

  function renderMarks(current) {
    const draft = mayFix(current) ? marked(current) : null;
    const items = draft ? [...draft.comments.map(comment => ({ comment })),
      ...[...draft.findings.keys()].sort().map(finding => ({ finding }))] : [];
    marksBox.hidden = !items.length;
    list(marksList, items, ({ comment, finding }) => {
      const item = element("li");
      if (comment) item.append(element("code", commentPlace(comment)), element("p", comment.text));
      else item.append(element("p", `Finding ${finding}`));
      const remove = button("Remove");
      remove.addEventListener("click", event => {
        const now = marked(run());
        if (!event.isTrusted || !now) return;
        if (comment) now.comments = now.comments.filter(other => spot(other) !== spot(comment) || other.text !== comment.text);
        else now.findings.delete(finding);
        render();
      }, listenerOptions);
      item.append(remove);
      return item;
    });
  }

  function renderResults() {
    const current = run(), result = current?.result;
    ui.results.hidden = !current;
    if (!current) return;
    const absent = [loading(current) ? "Loading" : FINISHED.includes(current.state) ? "None" : "Waiting", "quiet"];
    const report = !result ? absent :
      result.checks.some(check => ["failed", "timeout"].includes(check.state)) ? ["Failed", "bad"] :
      current.state === "verifying" || result.reviews.some(review => review.decision === "pending") ?
        ["Waiting", "quiet"] : ["Ready", "ok"];
    list(ui["results-rows"], [
      // A restarted coordinator keeps no plan, but these runs had theirs approved.
      ["Plan", !current.plan && !["ready", "applying", "applied"].includes(current.state) && !view.words.kept ? absent :
        current.state === "awaiting_plan" ? ["Needs you", "warn"] : ["Approved", "ok"]],
      ["Combined diff", result ? ["Ready", "ok"] : absent],
      ["Test and review report", report],
    ], ([name, [state, tone]]) => {
      const item = element("li");
      const value = element("span");
      pill(value, state, tone);
      item.append(element("span", name), value);
      return item;
    });
    // What the last apply or recovery did, and what the next one needs: a ready
    // run outlives the window, but only an open workspace's checkout can be written.
    const outcome = current.stages.find(stage => stage.id === "apply")?.detail ?? "";
    const closed = snapshot().owner ? "" :
      current.recoverable === true ? "Open the workspace with oc-box start to recover the apply." :
        current.state === "ready" ? "Open the workspace with oc-box start to apply these changes." : "";
    setText(ui["apply-detail"], !loading(current) ? [outcome && `Apply: ${outcome}`, closed].filter(Boolean).join(" ") :
      snapshot().owner ? "Loading the saved results…" : "Open the workspace with oc-box start to load the saved results.");
    const [heading, left, remedy] = view.words.unrestored;
    ui["unrestored-box"].hidden = !heading;
    setText(ui["unrestored-title"], heading);
    list(ui.unrestored, current.unrestored?.paths ?? []);
    setText(ui["unrestored-more"], [left, remedy].filter(Boolean).join(" "));
    for (const name of ["moved", "replies-box", "said-box", "asked-box", "unused-box", "untested", "files-box", "round-box", "conflicts-box", "dropped-box", "flags-box", "checks-box",
      "reviews-box", "details-lost"]) {
      ui[name].hidden = true;
    }
    ui.apply.hidden = !result;
    if (!result) {
      ackKey = "";
      marksBox.hidden = true;
      return;
    }
    ui["files-box"].hidden = false;
    setText(ui["files-count"], plural(result.files_total, "file"));
    const more = result.files_total - result.files.length;
    list(ui.files, [...result.files, ...(more > 0 ? [{ more }] : [])], fileItem);
    const changed = result.round_files ?? [];
    const asked = result.asked ?? [];
    const unused = [result.unused_message, ...(result.unused_comments ?? []).map(comment => `${commentPlace(comment)}: ${comment.text}`),
      ...(result.unused_findings ?? []).map(pick => `Finding ${pick.agent_id}:${pick.number}`)].filter(Boolean);
    const told = result.said ?? [];
    ui["said-box"].hidden = !told.length;
    setText(ui["said-title"], view.words.said_title);
    list(ui.said, told, text => element("li", text));
    ui["asked-box"].hidden = !asked.length;
    setText(ui["asked-title"], view.words.asked_title);
    list(ui.asked, asked, message => element("li", message));
    ui["unused-box"].hidden = !unused.length;
    setText(ui["unused-title"], view.words.unused);
    setText(ui.unused, unused.join("\n"));
    const said = result.replies ?? [];
    ui["replies-box"].hidden = !said.length;
    setText(repliesTitle, view.words.replies);
    list(repliesList, said, reply => {
      const item = element("li");
      item.append(element("strong", reply.name), element("p", reply.text));
      return item;
    });
    ui.untested.hidden = result.checks.length > 0;
    setText(ui.untested, view.words.not_tested);
    ui.moved.hidden = !result.moved_from;
    setText(ui.moved, result.moved_from ?
      `Moved from commit ${result.moved_from.slice(0, 12)} to ${current.base.slice(0, 12)}.` : "");
    ui["round-box"].hidden = !changed.length;
    const unlisted = (result.round_files_total ?? 0) - changed.length;
    list(ui["round-files"], [...changed, ...(unlisted > 0 ? [`and ${plural(unlisted, "more file")}`] : [])],
      path => element("li", path));
    ui["conflicts-box"].hidden = !result.conflicts.length;
    setText(ui["conflicts-title"], view.words.conflicts);
    list(ui.conflicts, result.conflicts, path => {
      const item = element("li");
      item.append(element("code", path));
      return item;
    });
    const dropped = result.dropped ?? [];
    ui["dropped-box"].hidden = !dropped.length;
    setText(ui["dropped-title"], view.words.dropped);
    list(ui.dropped, dropped, task => element("li", `${task.id} ${task.name}`));
    ui["flags-box"].hidden = !result.flags_total;
    setText(ui["flags-count"], plural(result.flags_total, "file"));
    const hidden = result.flags_total - result.flags.length;
    list(ui.flags, [...result.flags, ...(hidden > 0 ? [{ more: hidden }] : [])], flag => {
      const item = element("li");
      if (flag.more) item.textContent = `and ${plural(flag.more, "more file")}`;
      else item.append(element("code", flag.path), element("span", label(FLAGS, flag.category), "studio-orch-pill studio-orch-warn"));
      return item;
    });
    ui["checks-box"].hidden = false;
    reconcile(ui.checks, result.checks.length ? result.checks : [null], check => check ? check.name : "none", check => {
      const item = element("li");
      if (!check) {
        item.textContent = view.words.not_tested;
        return item;
      }
      const output = button("Show output");
      output.addEventListener("click", event => {
        if (event.isTrusted) openViewer("orch_output", output, { check: check.name });
      }, listenerOptions);
      item.append(element("strong", check.name), element("span"), element("code"), element("p"),
        element("p", "", "studio-orch-warning"), output);
      return item;
    }, (item, check) => {
      if (!check) return;
      const [, state, argv, baseline, replaced, output] = item.children;
      setText(item.firstElementChild, checkName(check));
      pill(state, label(CHECK_STATES, check.state),
        { passed: "ok", failed: "bad", timeout: "bad", running: "info" }[check.state] ?? "quiet");
      // A large view drops these; the plan holds the same commands.
      const command = check.argv.length ? check.argv :
        current.plan?.checks.find(planned => planned.name === check.name)?.argv ?? [];
      setText(argv, commandText(command));
      const also = check.baseline === "failed" && ["failed", "timeout"].includes(check.state);
      setText(baseline, also ? "Also fails without these changes." : BASELINES[check.baseline] ?? "");
      replaced.hidden = !check.replaced;
      if (check.replaced?.length) {
        replaced.replaceChildren(`${view.words.check_replaced}: `, element("code", commandText(check.replaced)));
      } else setText(replaced, check.replaced ? view.words.check_lost : "");
      output.hidden = result.details_lost === true;
      output.disabled = !ready() || ["waiting", "running"].includes(check.state);
    });
    setText(ui["details-lost"], view.words.details_lost);
    ui["details-lost"].hidden = !view.words.details_lost;
    ui["reviews-box"].hidden = !result.reviews.length;
    const objected = (result.earlier ?? []).flatMap(entry => entry.reviews
      .filter(review => review.decision === "changes-requested")
      .map(review => ({ ...review, judged: entry.round ? "an earlier result" : "the first result" })));
    ui["earlier-box"].hidden = !objected.length;
    list(ui.earlier, objected, reviewItem);
    // While a fix round is offered, the findings of this result can be picked for it.
    const pickable = mayFix(current);
    if (pickable) restoreMarks(current);
    list(ui.reviews, pickable ? result.reviews.map(review => ({ ...review, pick: true })) : result.reviews, reviewItem);
    const draft = marked(current);
    for (const box of ui.reviews.querySelectorAll("input")) box.checked = draft.findings.has(box.dataset.pick);
    renderMarks(current);
    function reviewItem(review) {
      const item = element("li");
      const state = element("span");
      pill(state, label(DECISIONS, review.decision),
        { approve: "ok", "changes-requested": "warn", invalid: "bad" }[review.decision] ?? "quiet");
      const who = review.judged ? `${agentName(review.agent_id)} on ${review.judged}` : agentName(review.agent_id);
      item.append(element("strong", who), state);
      const findings = element("ul");
      for (const [index, finding] of review.findings.entries()) {
        const entry = element("li");
        const place = finding.path ? `${finding.path}${finding.line ? `:${finding.line}` : ""}` : "";
        if (place) entry.append(element("code", place));
        entry.append(element("p", finding.text));
        if (review.pick) {
          const choice = element("label");
          const box = choice.appendChild(element("input"));
          box.type = "checkbox";
          box.dataset.pick = `${review.agent_id}:${index + 1}`;
          choice.append(` Fix this one (${box.dataset.pick})`);
          entry.append(choice);
        }
        findings.append(entry);
      }
      if (review.findings.length) item.append(findings);
      if (review.notes) item.append(element("p", review.notes));
      return item;
    }
    const applicable = current.state === "ready";
    const round = current.round?.number ?? 0;
    const key = `${current.id}/${result.head}/${result.write_set}/${result.apply.needs}/${round}`;
    if (key !== ackKey) {
      ackKey = key;
      ui.apply.reset();
    }
    ui["ack-flags"].hidden = !applicable || !result.apply.needs.includes("flags");
    ui["ack-replaced"].hidden = !applicable || !result.apply.needs.includes("replaced");
    ui["ack-findings"].hidden = !applicable || !result.apply.needs.includes("findings");
    ui["ack-unprotected"].hidden = !applicable || !result.apply.needs.includes("unprotected");
    ui.unprotected.hidden = ui["ack-unprotected"].hidden;
    setText(ui.unprotected, view.words.unprotected);
    list(ui.blockers, applicable || current.state === "failed" ? view.words.blockers : []);
    ui.diff.disabled = !ready();
    ui["apply-button"].hidden = remote || !applicable;
    ui["apply-button"].disabled = !mayApply();
    ui["apply-hint"].hidden = remote;
    const boxes = ["ack-flags", "ack-replaced", "ack-findings", "ack-unprotected", "unprotected"];
    if (remote) for (const name of boxes) ui[name].hidden = true;
  }

  function renderHost() {
    const current = run();
    const commands = remote && current ? hostCommands(current) : [];
    ui.host.hidden = !commands.length;
    reconcile(ui["host-commands"], commands, ([, command]) => command, () => {
      const item = element("li");
      item.append(element("p"), element("pre"));
      return item;
    }, (item, [text, command]) => {
      setText(item.firstElementChild, text);
      setText(item.lastElementChild, command);
    });
  }

  function mayApply() {
    const current = run(), apply = current?.result?.apply;
    // A "checkout" blocker leaves apply allowed, so that it can be tried again.
    return !remote && mayWrite() && snapshot().owner && current?.state === "ready" && apply?.allowed === true &&
      typeof current.result.write_set === "string" &&
      (!apply.needs.includes("flags") || ui.apply.elements.ack_flags.checked) &&
      (!apply.needs.includes("replaced") || ui.apply.elements.ack_replaced.checked) &&
      (!apply.needs.includes("findings") || ui.apply.elements.ack_findings.checked) &&
      (!apply.needs.includes("unprotected") || ui.apply.elements.ack_unprotected.checked);
  }

  function render() {
    renderHeader();
    renderRuns();
    renderGoal();
    renderNotice();
    renderRun();
    renderPlan();
    renderAgents();
    renderAgent();
    renderRequests();
    renderAttention();
    renderNotes();
    renderResults();
    renderHost();
    if (!run()) closeViewer();
    renderViewer();
    guard();
  }

  // ---- guarded controls --------------------------------------------------------
  // A control that answers, approves, applies or confirms stays disarmed for a
  // moment after its card appears, changes or moves, and disarmed it is inert.
  // One that allows also waits until everything it allows has been on screen.

  // Each card's controls, and what they stand for: the part from "from" to "to".
  function guardedCards() {
    const cards = [];
    const add = (id, controls, card = {}) => {
      const shownControls = controls.filter(node => node.getClientRects().length);
      if (shownControls.length) cards.push({ text: "", ...card, id, controls: shownControls });
    };
    for (const card of ui.requests.children) {
      if (card.dataset.kind === "question") {
        // Neither answer allows anything, so neither waits for the question to be read.
        add(card.dataset.key, [...card.querySelector(".studio-orch-buttons").children],
          { text: `${card.children[1].textContent}\n${card.children[2].textContent}` });
        continue;
      }
      const row = card.querySelector(".studio-orch-buttons");
      const parts = Array.from(card.children);
      const text = parts.slice(0, parts.indexOf(row)).map(part => part.textContent).join("\n");
      const [once, all, deny] = row.children;
      add(card.dataset.key, [once, all], { box: card, from: card, to: row, hint: card.lastElementChild, text });
      // Denying is safe, so it needs no reading; a stray second click must still not do it.
      add(`${card.dataset.key}/deny`, [deny, card.querySelector("form button")], { text });
    }
    const current = run();
    if (current?.plan) {
      add(`plan/${current.id}/${current.plan.revision}`, [ui.approve], {
        box: ui.plan, from: ui.plan, to: ui.approve, hint: ui["plan-hint"], text: ui["plan-details"].textContent,
      });
    }
    if (current?.result) {
      const { needs } = current.result.apply;
      // The confirmations follow what they confirm, which must have been read.
      const from = needs.includes("flags") ? ui["flags-box"] : needs.includes("replaced") ? ui["checks-box"] :
        needs.includes("findings") ? ui["reviews-box"] : null;
      const { ack_flags, ack_replaced, ack_findings, ack_unprotected } = ui.apply.elements;
      add(`apply/${current.id}/${current.result.head}/${current.result.write_set}/${needs}`,
        [ui["apply-button"], ack_flags, ack_replaced, ack_findings, ack_unprotected],
        { box: ui.results, from, to: ui.apply, hint: ui["apply-hint"],
          text: [ui["flags-box"], ui["checks-box"], ui["reviews-box"]].map(box => box.textContent).join("") });
    }
    for (const name of ["run-confirm", "agent-confirm"]) {
      const yes = ui[name].querySelector("[data-orch-guard]");
      if (yes) add(`${name}/${ui[name].textContent}`, [yes]);
    }
    add("connect", [ui.connect]);
    return cards;
  }

  // Notes the part of a card that is on screen and has nothing on top of it.
  function noteRead(state, box, region) {
    const view = win.visualViewport, clip = panel.getBoundingClientRect();
    const left = view?.offsetLeft ?? 0, above = view?.offsetTop ?? 0;
    if (region.left < Math.max(left, clip.left) - 1 ||
        region.right > Math.min(left + (view?.width ?? win.innerWidth), clip.right) + 1) return;
    const under = ui.jump.hidden ? above : ui.jump.getBoundingClientRect().bottom;  // covered is unseen
    const top = Math.max(0, Math.max(above, clip.top, under) - region.top);
    const bottom = Math.min(region.height,
      Math.min(above + (view?.height ?? win.innerHeight), clip.bottom) - region.top);
    if (bottom - top < 2) return;
    const x = (region.left + region.right) / 2;
    if ([top + 1, (top + bottom) / 2, bottom - 1].some(
      y => !box.contains(document.elementFromPoint(x, region.top + y)))) return;
    const spans = [...state.read, [top, bottom]].sort((a, b) => a[0] - b[0]);
    state.read = [spans[0]];
    for (const [start, end] of spans.slice(1)) {
      const last = state.read.at(-1);
      if (start <= last[1] + 1) last[1] = Math.max(last[1], end);
      else state.read.push([start, end]);
    }
  }

  // Requests are listed first, so one out of view is above; say so over the content.
  function pointToRequests() {
    const last = shown ? ui.requests.lastElementChild : null;
    const top = Math.max(panel.getBoundingClientRect().top, win.visualViewport?.offsetTop ?? 0);
    const gone = last !== null && last.getBoundingClientRect().bottom < top + 48;
    if (gone) setText(ui.jump, `\u2191 ${plural(ui.requests.childElementCount, "request")} waiting`);
    ui.jump.hidden = !gone;
  }

  function guard() {
    pointToRequests();  // before noting what is read, which the notice may cover
    const now = win.performance.now();
    const cards = shown ? guardedCards() : [];
    const present = new Set(cards.map(card => card.id));
    for (const id of guards.keys()) if (!present.has(id)) guards.delete(id);
    const hinted = new Set(cards.map(card => card.hint));
    for (const hint of panel.querySelectorAll(".studio-orch-read-hint")) {
      if (!hinted.has(hint)) hint.classList.remove("studio-orch-unread");
    }
    for (const card of cards) {
      let region = null;
      if (card.from) {
        const box = card.from.getBoundingClientRect();
        region = { left: box.left, right: box.right, top: box.top,
          height: card.to.getBoundingClientRect().top - box.top };
      }
      const width = region ? region.right - region.left : 0, height = region?.height ?? 0;
      let state = guards.get(card.id);
      // New text or a new size starts over. Sizes vary by a fraction of a pixel as the page scrolls.
      if (state?.text !== card.text || Math.abs(state.width - width) > 1 || Math.abs(state.height - height) > 1) {
        guards.set(card.id, state = { text: card.text, width, height, places: "", since: now, read: [] });
      }
      // The notice coming or going counts as movement: a click may have been meant for it.
      const places = [ui.jump.hidden, ...card.controls.map(node => {
        const place = node.getBoundingClientRect();
        return `${Math.round(place.left)},${Math.round(place.top)}`;
      })].join(" ");
      if (state.places !== places) Object.assign(state, { places, since: now });
      if (region) noteRead(state, card.box, region);
      const seen = !region || region.height < 2 ||
        (state.read.length === 1 && state.read[0][0] <= 1 && state.read[0][1] >= region.height - 1);
      const armed = seen && now - state.since >= ARM_MS;
      for (const node of card.controls) node.setAttribute("aria-disabled", String(!armed));
      card.hint?.classList.toggle("studio-orch-unread", !seen);
    }
  }

  function guardSoon() {
    if (!guardFrame) guardFrame = win.requestAnimationFrame(() => { guardFrame = 0; guard(); });
  }

  // Another width, by a resize or zoom, lays the text out again, so it has to be
  // read again. Another height lays nothing out, and a phone's address bar makes
  // one on every scroll; what moved still has to be still again.
  let laidOut = win.innerWidth;
  function resized() {
    if (win.innerWidth !== laidOut) guards.clear();
    laidOut = win.innerWidth;
    guardSoon();
  }

  // Checked again at the moment of use, in case the card moved since the last look.
  panel.addEventListener("click", event => {
    const control = event.target.closest?.("[data-orch-guard]");
    if (!control) return;
    guard();
    if (event.detail > 1 || control.getAttribute("aria-disabled") !== "false") {
      event.preventDefault();  // a checkbox stays as it was, and no form is sent
      event.stopImmediatePropagation();
    }
  }, { ...listenerOptions, capture: true });
  panel.addEventListener("keydown", event => {
    if (event.repeat && event.target.closest?.("[data-orch-guard]")) event.preventDefault();
  }, { ...listenerOptions, capture: true });
  document.addEventListener("scroll", guardSoon, { ...listenerOptions, capture: true, passive: true });
  win.addEventListener("resize", resized, listenerOptions);
  win.visualViewport?.addEventListener("resize", resized, listenerOptions);
  win.visualViewport?.addEventListener("scroll", guardSoon, listenerOptions);

  // ---- events ------------------------------------------------------------------

  const on = (node, type, handler) => node.addEventListener(type, event => {
    if (event.isTrusted && alive()) handler(event);
  }, listenerOptions);

  ui.goal.addEventListener("submit", event => {
    event.preventDefault();
    if (event.isTrusted && alive()) void start();
  }, listenerOptions);
  on(goal.goal, "keydown", event => {
    if (event.key === "Enter" && (event.ctrlKey || event.metaKey) && !event.isComposing) {
      event.preventDefault();
      void start();
    }
  });
  on(ui.goal, "change", renderGoal);
  on(ui.goal, "focusin", () => {
    renderGoal();
    schedule(0);
  });
  on(ui.ack, "click", () => {
    unconfirmedStart = false;
    say("");
    renderGoal();
    goal.goal.focus();
  });
  on(ui.connect, "click", async () => {
    if (status !== "stopped" || writing) return;
    const result = await send("connect", {});
    say(result.status === "ok" ? "Factory started." : why(result), result.status === "unconfirmed");
    render();
  });
  on(actions.pause, "click", () => act("orch_pause", { run_id: selectedRun }, "Paused. Running turns finish."));
  on(actions.resume, "click", () => act("orch_resume", { run_id: selectedRun }, "Resumed."));
  on(actions.stop, "click", () => {
    const current = run(), round = current && running(current);
    const counts = current?.round?.kind === "fix" ? " The fix round still counts." : "";
    askConfirm({
      box: "run", action: "orch_stop", payload: { run_id: selectedRun }, opener: actions.stop,
      text: round ? `Stop this round? Its agents end and the previous result is kept.${counts}` :
        "Stop this run? Every agent ends and its results are removed.",
      yes: round ? "Stop round" : "Stop run", no: "Keep running", done: "Stopped.",
    });
  });
  for (const [kind, yes, done] of [["move", "Move", "Move requested."],
    ["verify", "Verify again", "Verification requested."]]) {
    on(actions[kind], "click", () => {
      const current = run();
      if (!current?.result) return;
      const round = (current.round?.number ?? 0) + 1;
      askConfirm({
        box: "run", action: `orch_${kind}`, payload: { run_id: selectedRun, head: current.result.head, round },
        opener: actions[kind], text: view.words[kind], yes, no: "Not now", done,
      });
    });
  }
  on(actions.fix, "click", () => {
    const current = run();
    if (!current?.result) return;
    const round = (current.round?.number ?? 0) + 1;
    const needed = (current.offers ?? []).some(offer => offer.action === "fix" && offer.needs_message === true);
    // Comments or picked findings say what to change, so no message is needed with them.
    const must = needed && !Object.keys(fixParts(current)).length;
    askConfirm({
      box: "run", action: "orch_fix", payload: { run_id: selectedRun, head: current.result.head, round },
      opener: actions.fix, text: view.words.fix, required: needed, initial: current.result.unused_message,
      message: must ? "What should the fixer change? (required)" : "A message for the fixer (optional)",
      summary: () => fixSummary(run()), extra: () => fixParts(run()),
      sent: () => {
        const draft = marks.get(current.id);
        if (draft) Object.assign(draft, { comments: [], findings: new Map(), restored: "" });
        render();
      },
      yes: "Start fix round", no: "Not now", done: "Fix round requested.",
    });
  });
  on(ui.reviews, "change", event => {
    const box = event.target, current = run(), draft = marked(current);
    if (!box.dataset.pick || !draft) return;
    if (!box.checked) draft.findings.delete(box.dataset.pick);
    else if (draft.findings.size >= PICKED) {
      box.checked = false;
      say(`A fix round takes at most ${PICKED} findings.`);
    } else draft.findings.set(box.dataset.pick, findingText(current.result, box.dataset.pick));
    render();
  });
  on(ui["viewer-body"], "click", event => {
    const line = event.target.closest("[data-orch-line]");
    if (line && !String(win.getSelection() ?? "")) pickLine(line);  // selecting text is not picking
  });
  on(ui["viewer-body"], "keydown", event => {
    const line = event.target.closest("[data-orch-line]");
    if (!line) return;
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      pickLine(line);
      return;
    }
    const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
    const lines = step ? Array.from(ui["viewer-body"].querySelectorAll("[data-orch-line]")) : [];
    const next = lines[lines.indexOf(line) + step];
    if (!next) return;
    event.preventDefault();
    line.tabIndex = -1;
    next.tabIndex = 0;
    next.focus();
  });
  on(commentCancel, "click", () => closeComment(true));
  on(commentForm, "keydown", event => {
    if (event.key !== "Escape") return;
    event.stopPropagation();  // the diff stays open
    closeComment(true);
  });
  commentForm.addEventListener("submit", event => {
    event.preventDefault();
    if (!event.isTrusted || !picking || !commentable()) return;
    const text = tidy(commentText.value).replace(/\n/gu, " ").trim();
    if (!text) return say("Write the comment first.");
    if (bytes(text) > COMMENT_BYTES) return say("Shorten the comment to 500 bytes or less.");
    const draft = marked(run());
    const comment = { ...picking.place, text };
    const at = draft.comments.findIndex(other => spot(other) === spot(comment));
    if (at < 0 && draft.comments.length >= COMMENTS) return say(`A fix round takes at most ${COMMENTS} comments.`);
    draft.comments.splice(at < 0 ? draft.comments.length : at, 1, comment);
    say("Comment added for the next fix round.");
    closeComment(true);
    render();
  }, listenerOptions);
  on(reviseOpen, "click", () => {
    reviseForm.hidden = !reviseForm.hidden;
    reviseOpen.setAttribute("aria-expanded", String(!reviseForm.hidden));
    if (!reviseForm.hidden) reviseText.focus();
  });
  on(reviseForm, "input", () => revisions.set(reviseFor, reviseText.value));
  on(reviseForm, "keydown", event => {
    if (event.key !== "Escape") return;
    reviseForm.hidden = true;
    reviseOpen.setAttribute("aria-expanded", "false");
    reviseOpen.focus();
  });
  reviseForm.addEventListener("submit", async event => {
    event.preventDefault();
    const current = run();
    if (!event.isTrusted || !mayWrite() || current?.state !== "awaiting_plan") return;
    const typed = reviseText.value, comment = tidy(typed);
    if (!comment.trim() || bytes(comment) > MESSAGE_BYTES) {
      say(comment.trim() ? "Shorten the message to 2,000 bytes or less." : "Say what to change first.");
      return;
    }
    const result = await act("orch_revise",
      { run_id: current.id, plan_revision: current.plan.revision, comment }, "Changes requested.");
    if (result?.status !== "ok" || revisions.get(current.id) !== typed) return;
    revisions.delete(current.id);
    if (reviseFor === current.id) {  // the revised plan may show before a state without this form does
      reviseForm.reset();
      reviseForm.hidden = true;
    }
  }, listenerOptions);
  on(actions.discard, "click", () => askConfirm({
    box: "run", action: "orch_discard", payload: { run_id: selectedRun }, opener: actions.discard,
    text: view.words.kept ? "Discard the kept changes, check output and reviews? They cannot be brought back." :
      "Discard this run's results? They cannot be brought back.",
    yes: "Discard", no: "Keep them", done: "Discarded.",
  }));
  on(actions.delete, "click", () => askConfirm({
    box: "run", action: "orch_delete", payload: { run_id: selectedRun, kept: view.words.keeps }, opener: actions.delete,
    lost: view.words.delete, text: `Delete this run? ${view.words.delete}`,
    yes: "Delete run", no: "Keep it", done: "Removed from the list.",
  }));
  on(actions.recover, "click", () => askConfirm({
    box: "run", action: "orch_recover", payload: { run_id: selectedRun }, opener: actions.recover,
    text: "Recover the unfinished apply? Factory puts back the files it had replaced, or tidies up if it had " +
      "finished. Files you changed since are kept.",
    yes: "Recover", no: "Not now", done: "Recovering. The result appears under Apply.",
  }));
  on(ui["agent-stop"], "click", () => {
    const drop = (run()?.offers ?? []).some(offer => offer.action === "drop" && offer.agent_id === selectedAgent);
    askConfirm({
      box: "agent", action: "orch_stop_agent", payload: { run_id: selectedRun, agent_id: selectedAgent },
      opener: ui["agent-stop"], no: "Keep it",
      ...(drop ? {
        text: `Drop the ${agentName(selectedAgent)} task? It is skipped, and the run goes on without it.`,
        yes: "Drop task", done: "Task dropped.",
      } : {
        text: `Stop the ${agentName(selectedAgent)} agent? Its task is skipped.`,
        yes: "Stop agent", done: "Agent stopped.",
      }),
    });
  });
  on(ui["agent-retry"], "click", () => {
    const agent = run()?.agents.find(item => item.id === selectedAgent);
    if (!agent) return;
    askConfirm({
      box: "agent", action: "orch_retry_agent",
      payload: { run_id: selectedRun, agent_id: selectedAgent, attempt: agent.attempt + 1 },
      opener: ui["agent-retry"], text: `Retry the ${agentName(selectedAgent)} agent? ${view.words.retry_warning}`,
      message: "A message for the agent (optional)", yes: "Retry", no: "Not now", done: "Retry requested.",
    });
  });
  on(ui.approve, "click", () => {
    const current = run();
    if (current?.plan) void act("orch_approve", { run_id: current.id, plan_revision: current.plan.revision }, "Plan approved.");
  });
  on(ui["agent-transcript"], "click", () => openViewer("orch_transcript", ui["agent-transcript"], { agent_id: selectedAgent }));
  on(ui["agent-message"], "click", () => {
    ui.message.hidden = !ui.message.hidden;
    ui["agent-message"].setAttribute("aria-expanded", String(!ui.message.hidden));
    if (!ui.message.hidden) ui.message.elements.text.focus();
  });
  on(ui.message, "input", () => drafts.set(messageKey, ui.message.elements.text.value));
  on(ui.message, "keydown", event => {
    if (event.key !== "Escape") return;
    ui.message.hidden = true;
    ui["agent-message"].setAttribute("aria-expanded", "false");
    ui["agent-message"].focus();
  });
  ui.message.addEventListener("submit", async event => {
    event.preventDefault();
    if (!event.isTrusted || !mayWrite()) return;
    const key = messageKey, typed = ui.message.elements.text.value, text = tidy(typed);
    if (!text.trim() || bytes(text) > MESSAGE_BYTES) {
      say(text.trim() ? "Shorten the message to 2,000 bytes or less." : "Write a message first.");
      return;
    }
    const result = await act("orch_message", { run_id: selectedRun, agent_id: selectedAgent, text }, "Message sent.");
    if (result?.status === "ok") {
      if (drafts.get(key) === typed) drafts.delete(key);
      if (messageKey === key && ui.message.elements.text.value === typed) ui.message.reset();
    }
  }, listenerOptions);
  on(ui["attention-open"], "click", () => {
    const current = run();
    const plan = current?.state === "awaiting_plan";
    if (plan) ui["plan-details"].open = true;
    const target = current?.recoverable === true ? (remote ? ui.host : actions.recover) :
      plan ? ui["plan-title"] : ui.diff;
    target.scrollIntoView({ block: "nearest" });
    target.focus({ preventScroll: true });
  });
  on(ui.jump, "click", () => {
    const first = ui.requests.firstElementChild;
    if (!first) return;
    first.querySelector("h3").focus({ preventScroll: true });  // never a control that answers
    first.scrollIntoView({ block: "start" });
  });
  on(ui.apply, "change", () => { ui["apply-button"].disabled = !mayApply(); });
  ui.apply.addEventListener("submit", event => {
    event.preventDefault();
    const current = run();
    if (!event.isTrusted || !mayApply() || ui["apply-button"].getAttribute("aria-disabled") !== "false") return;
    const { needs } = current.result.apply;
    void act("orch_apply", {
      run_id: current.id, head: current.result.head, write_set: current.result.write_set,
      ack_flags: needs.includes("flags"), ack_findings: needs.includes("findings"),
      ...(needs.includes("replaced") ? { ack_replaced: true } : {}),
      ...(needs.includes("unprotected") ? { ack_unprotected: true } : {}),
      // The rounds the results were shown with.
      ...(current.round ? { result_round: current.round.number } : {}),
    }, "Applying to your checkout.");
  }, listenerOptions);
  on(ui.diff, "click", () => openViewer("orch_diff", ui.diff, {}));
  on(ui["viewer-more"], "click", () => { if (viewer) void loadViewer(viewer).catch(() => lose("offline")); });
  on(ui["viewer-close"], "click", () => closeViewer(true));
  on(ui.viewer, "keydown", event => { if (event.key === "Escape") closeViewer(true); });

  function suspend(next) {
    epoch += 1;
    win.clearTimeout(timer);
    refocus = null;
    lose(next);
  }

  document.addEventListener("visibilitychange", () => {
    if (document.hidden) suspend("loading");
    else schedule(0);
  }, listenerOptions);
  win.addEventListener("offline", () => suspend("offline"), listenerOptions);
  win.addEventListener("online", () => { status = "loading"; render(); schedule(0); }, listenerOptions);
  for (const event of ["popstate", "hashchange"]) {
    win.addEventListener(event, () => { suspend("loading"); schedule(0); }, listenerOptions);
  }
  listenerOptions.signal.addEventListener("abort", () => {
    opened = shown = false;
    win.clearInterval(guardTimer);
    suspend("loading");
    ui.goal.reset();
    badge.remove();
  }, { once: true });
  render();

  return {
    show() {
      if (shown) return;
      opened = shown = true;
      guardTimer = win.setInterval(guard, GUARD_MS);
      status = view ? status : "loading";
      render();
      schedule(0);
    },
    hide() {
      if (!shown) return;
      shown = false;
      win.clearInterval(guardTimer);
      // Keep only what the tab badge needs; the next visit reads the rest afresh.
      epoch += 1;
      stale = true;
      if (view) view = { ...view, run: null, words: null };
      forget();
      render();
      schedule(BADGE_MS);
    },
    mayRead: () => online() && opened,
    mayWrite: watching,
  };
}

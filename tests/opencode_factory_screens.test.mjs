// node --test tests/opencode_factory_screens.test.mjs
// The screen rules of docs/plans/factory-native-ui.md, numbered as there.
import assert from "node:assert/strict"
import { mkdtempSync, readFileSync, rmSync } from "node:fs"
import * as nodeModule from "node:module"
import { createServer } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import {
  AGENT_OPTIONS, allows, answers, answersFor, appliable, APPLY_TIMEOUT, applyRun, APPROVAL_OPTIONS,
  approvable, ARM_MS, binding, builders, confirmationGone, refusedText,
  capable, checksWithOutput, clampTop, clearText, confirmOptions, cover, covered,
  counted, createChannel, createDocument, createTranscript, createWrapper, diffPages, discardable, DWELL_MS,
  headerText, keepsWork, needsMessage, restored, offeredFor, retryAgent, stoppableAgents,
  ALERTS, ensureFactory, gate, HIDDEN_NOTICE, HIDDEN_PATTERNS_NOTICE, joinPages, modelList, newAlerts, normalize,
  PERMISSION_OPTIONS, planText, questionText, questionTitle, rearm, removable, resultText, runLines,
  runRows, startRun, startText, stateText, stoppable, stopOptions, textProblem, track,
  UNCONFIRMED_TEXT, visible, watchAlerts, wrapRows, write,
  commentLine, commentOptions, findingOptions, fixRun, numberedFindings, parseComments, pickKey, requestSummary,
  runOptions, startOptions, unusedRequest, REPORTS_KEPT_TEXT, REQUIRED_FAILS_TEXT, REVIEWER2_TEXT, REVIEWER_WEB_TEXT,
} from "../src/oc_box/factory_tui_rules.mjs"

const HIDDEN = "evil\u202egpj.sh\x1b[2J"
const run = {
  id: "F-0000000000000001", title: HIDDEN, state: "ready", group: "needs_you", paused: false,
  reason: null, recoverable: false, permissions: "ask", max_agents: 2, truncated: false,
  summary: HIDDEN, warnings: ["uncommitted", HIDDEN],
  stages: ["plan", "build", "combine", "verify", "apply"].map((id) => ({ id, state: "done", detail: HIDDEN })),
  agents: [{ id: "t1", role: "builder", name: HIDDEN, state: "done", group: "done", latest: HIDDEN }],
  requests: [{ id: "q1", agent_id: "t1", kind: "permission", action: "shell", resources: [`echo ${HIDDEN}\nrm x`],
    patterns: [HIDDEN], host: "", message: HIDDEN, held: true, created_at: 1 }],
  notes: [{ seq: 3, from: "t1", to: "all", kind: "finding", delivery: "delivered", text: HIDDEN }],
  plan: { revision: 1, summary: HIDDEN, tasks: [{ name: HIDDEN, goal: HIDDEN, paths: [HIDDEN] }],
    checks: [{ name: HIDDEN, argv: ["sh", "-c", HIDDEN] }], prepare: [["pip", HIDDEN]] },
  result: {
    head: "b".repeat(40), files_total: 1, flags_total: 1, details_lost: false, conflicts: [HIDDEN],
    files: [{ path: HIDDEN, status: "M", added: 1, removed: null }],
    flags: [{ path: HIDDEN, category: "ci" }],
    checks: [{ name: HIDDEN, argv: [], state: "failed", baseline: "passed" }],
    reviews: [{ agent_id: "r1", decision: "approve", notes: HIDDEN, findings: [{ path: HIDDEN, line: 2, text: HIDDEN }] }],
    apply: { allowed: false, needs: ["flags"], blockers: ["checks"] },
  },
}

// ---- rule 1: nothing approved unseen --------------------------------------------

const clear = () => false
const at = (now, extra = {}) =>
  ({ top: 0, width: 80, height: 20, total: 50, more: false, now, covered: clear, ...extra })
const readAll = () => {
  let seen = track(undefined, at(0))
  for (const [now, top] of [[200, 0], [210, 20], [400, 20], [410, 30], [600, 30]]) {
    seen = track(seen, at(now, { top }))
  }
  return seen
}

test("rule 1: only rows that stayed up, in order and uncovered, count", () => {
  assert.equal(cover(0, 0, 20, 100), 20)
  assert.equal(cover(20, 80, 20, 100), 20) // jumped to the end
  assert.equal(cover(90, 85, 20, 100), 100)
  let seen = track(undefined, at(0))
  assert.equal(track(seen, at(DWELL_MS - 1)).high, 0)
  seen = track(seen, at(DWELL_MS))
  assert.equal(seen.high, 20)
  seen = track(seen, at(500, { top: 19 })) // moved: waits again
  assert.equal(track(seen, at(501, { top: 19 })).high, 20)
  // Something is over it: nothing counts, and it must stay up again afterwards.
  seen = track(seen, at(900, { top: 19, covered: () => true }))
  assert.deepEqual([seen.high, seen.blocked], [20, true])
  assert.equal(track(seen, at(900 + DWELL_MS - 1, { top: 19 })).high, 20)
  assert.equal(track(seen, at(900 + DWELL_MS, { top: 19 })).high, 39)
  // Rows that arrive under a still screen wait like any others.
  let empty = track(undefined, at(0, { total: 0 }))
  empty = track(empty, at(1000))
  assert.equal(empty.high, 0)
  assert.equal(track(empty, at(1000 + DWELL_MS)).high, 20)
  // Another width, and dropped transcript entries, start over.
  assert.equal(track(readAll(), at(2000, { width: 60 })).high, 0)
  assert.equal(track(readAll(), at(2000, { epoch: 1 })).high, 0)
})

test("rule 1: all of it means every row, and the last page", () => {
  const seen = readAll()
  assert.equal(seen.high, 50)
  assert.ok(seen.doneAt !== undefined)
  let paged = track(undefined, at(0, { total: 10, more: true }))
  paged = track(paged, at(500, { total: 10, more: true }))
  assert.deepEqual([paged.high, paged.doneAt], [10, undefined])
  assert.equal(track(paged, at(600, { total: 10 })).doneAt, 600) // the last page was empty
  // Rows that arrive later undo it.
  assert.equal(track(seen, at(700, { top: 30, total: 60 })).doneAt, undefined)
})

// A renderer whose last frame shows `screen`, mouse or not.
const drawn = (...screen) => ({
  currentRenderBuffer: { getRealCharBytes: () => new TextEncoder().encode(screen.join("\n")) },
})

test("rule 1: a row counts only if the drawn frame shows it", () => {
  const box = { x: 1, y: 1, width: 20, height: 3 }
  const rows = ["+echo one", "  | 漢字 🎉 é"]
  const clean = [" Title               ", " +echo one", "   | 漢字 🎉 é      ", "", " status"]
  assert.equal(covered(drawn(...clean), box, rows), false)
  const over = (line, text) => clean.map((shown, i) => (i === line ? text : shown))
  assert.equal(covered(drawn(...over(1, " +echo on┃ toast")), box, rows), true) // over the text
  assert.equal(covered(drawn(...over(1, " +echo one       ┃ toast")), box, rows), true) // beside it
  assert.equal(covered(drawn(...over(2, "   | 漢字    é")), box, rows), true) // blanked out
  assert.equal(covered(drawn(...over(3, "   popup")), box, rows), true) // below the last row
  assert.equal(covered(drawn(...over(0, "toast")), box, rows), false) // outside the text
  assert.equal(covered(drawn(), box, rows), true) // nothing drawn
  assert.equal(covered({}, box, rows), true) // unknown counts as covered
  assert.equal(covered(drawn(...clean), undefined, rows), true)
  // A hit test is not asked: with the mouse off it finds nothing anywhere.
  assert.equal(covered({ ...drawn(...clean), hitTest: () => 0 }, box, rows), false)
})

test("rule 1: a taller or shorter window keeps what was read, another width does not", () => {
  const seen = readAll()
  const shorter = track(seen, at(1000, { top: 30, height: 19 }))
  assert.deepEqual([shorter.high, shorter.doneAt], [seen.high, seen.doneAt])
  assert.equal(track(shorter, at(1001, { top: 30 })).high, seen.high)
  let partly = track(undefined, at(0))
  partly = track(partly, at(DWELL_MS))
  assert.equal(partly.high, 20)
  // Rows that a taller window adds must stay up before they count.
  const taller = track(partly, at(500, { height: 30 }))
  assert.equal(taller.high, 20)
  assert.equal(track(taller, at(501, { height: 30 })).high, 20)
  assert.equal(track(taller, at(500 + DWELL_MS, { height: 30 })).high, 30)
  assert.equal(track(partly, at(500, { width: 79 })).high, 0)
})

test("rule 1: a scroll past the end after a resize is taken back", () => {
  assert.equal(clampTop(40, 50, 20), 30)
  assert.equal(clampTop(40, 50, 60), 0)
  assert.equal(clampTop(-1, 50, 20), 0)
})

// ---- rule 2: arming -------------------------------------------------------------

test("rule 2: an answer arms a moment after the last row, and again after the host's screen", () => {
  const seen = readAll()
  const done = seen.doneAt
  assert.equal(gate(undefined, 0, false), "unread")
  assert.equal(gate(track(undefined, at(0)), 9999, false), "unread")
  assert.equal(gate(seen, done + ARM_MS - 1, false), "arming")
  assert.equal(gate(seen, done + ARM_MS, false), "open")
  const back = rearm(seen, done + 5000)
  assert.equal(gate(back, done + 5000 + ARM_MS - 1, false), "arming")
  assert.equal(gate(back, done + 5000 + ARM_MS, false), "open")
  assert.equal(gate(rearm(track(undefined, at(0)), 1), 9999, false), "unread")
  // Scrolling back over what was read does not disarm.
  assert.equal(gate(track(seen, at(done + ARM_MS, { top: 0 })), done + ARM_MS + 1, false), "open")
  for (const state of ["unread", "arming"]) {
    assert.ok(!allows({ key: "a" }, state))
    assert.ok(allows({ key: "d", anytime: true }, state))
  }
  assert.ok(allows({ key: "a" }, "open"))
})

test("rule 2: a request that cannot be shown whole can only be denied", () => {
  const request = run.requests[0]
  assert.deepEqual(answersFor(request), ["once", "run", "deny"])
  assert.deepEqual(answersFor({ ...request, message: HIDDEN_NOTICE }), ["deny"])
  assert.deepEqual(answersFor({ ...request, message: HIDDEN_PATTERNS_NOTICE }), ["once", "deny"])
  assert.deepEqual(answersFor({ ...request, kind: "network", message: HIDDEN_NOTICE }), ["once", "run", "deny"])
  const limited = questionText(run, { ...request, message: HIDDEN_NOTICE })
  assert.ok(limited.startsWith(`! ${HIDDEN_NOTICE}`))
  assert.doesNotMatch(limited, /would also allow/)
})

test("rule 2: a long command is read whole, and only its one-line preview is cut", () => {
  const command = `python3 - <<'E'\n${"print(1)\n".repeat(600)}E\nrm -rf build`
  const request = { ...run.requests[0], resources: [command], patterns: ["python3 *"] }
  const text = questionText(run, request)
  assert.equal(text.split("\n").filter((line) => line.includes("print(1)")).length, 600)
  assert.match(text, /rm -rf build/)
  const title = questionTitle(run, request)
  assert.ok(title.length < 300 && title.endsWith("\u2026"), title)
})

// ---- rule 3: bound to what was read ---------------------------------------------

test("rule 3: a changed plan, result or request is told apart, and nothing may follow", () => {
  const reply = { run: { ...run, state: "awaiting_plan" }, generation: "a".repeat(32) }
  const changed = (kind, change, id) => binding[kind](reply, id) !== binding[kind]({ ...reply, ...change }, id)
  assert.ok(changed("plan", { run: { ...reply.run, plan: { ...run.plan, revision: 2 } } }))
  assert.ok(changed("plan", { run: { ...reply.run, state: "preparing" } })) // approved elsewhere
  assert.ok(changed("plan", { generation: "b".repeat(32) })) // another coordinator
  for (const kind of ["result", "diff", "output"]) {
    assert.ok(changed(kind, { run: { ...run, result: { ...run.result, head: "c".repeat(40) } } }))
  }
  assert.ok(changed("notes", { run: { ...run, notes: [...run.notes, { seq: 4 }] } }))
  assert.ok(changed("result", { run: { ...run, round: { number: 1 } } })) // may add objections
  const clean = { action: "fix", needs_message: true }
  assert.ok(needsMessage({ offers: [clean] }) && !needsMessage({ offers: [{ action: "fix" }] }))
  const request = run.requests[0]
  assert.ok(changed("question", { run: { ...reply.run, requests: [] } }, "q1"))
  assert.ok(changed("question", { run: { ...reply.run, requests: [{ ...request, held: false }] } }, "q1"))
  assert.ok(changed("question", { generation: "b".repeat(32) }, "q1"))
  // Another question, or the same one later, changes nothing about this one.
  const more = { ...reply.run, requests: [{ ...request, created_at: 2 }, { ...request, id: "q2" }] }
  assert.ok(!changed("question", { run: more }, "q1"))
  // A running run's plan does not lock while its stages move on.
  const building = { run: { ...run, state: "building" }, generation: "a".repeat(32) }
  assert.equal(binding.plan(building), binding.plan({ ...building, run: { ...run, state: "combining" } }))
  assert.equal(gate(readAll(), 1e9, true), "stale")
  assert.ok(!allows({ key: "d", anytime: true }, "stale"))
})

test("rule 3: several resources cannot pass for one, and the request's words are labelled", () => {
  const request = { ...run.requests[0], message: "why", patterns: ["a *"] }
  const two = questionText(run, { ...request, resources: ["a", "b"] })
  const one = questionText(run, { ...request, resources: ["a\nb"] })
  assert.match(two, /\n1 of 2:\n {2}\| a\n2 of 2:\n {2}\| b\n/)
  assert.match(one, /asks to run:\n {2}\| a\n {2}\| b\n/)
  assert.match(one, /\nSent with the request:\n {2}\| why\n/)
  assert.match(questionText(run, { ...request, patterns: ["a *", "b *"] }),
    /would also allow:\n1 of 2:\n {2}\| a \*\n2 of 2:\n {2}\| b \*/)
  assert.match(questionTitle(run, { ...request, resources: ["a", "b"] }), /: a \(and 1 more\)$/)
  // A one-line preview marks where lines end, so two commands do not read as one.
  assert.match(questionTitle(run, { ...request, resources: ["echo one\nsleep 1"] }), /: echo one \u23ce sleep 1$/)
})

// ---- rule 4: written out --------------------------------------------------------

test("rule 4: invisible, control and right-to-left characters are written out", () => {
  assert.equal(visible("a\u202eb\u200bc\u00a0d\u3164"), "a⟦U+202E⟧b⟦U+200B⟧c⟦U+00A0⟧d⟦U+3164⟧")
  assert.equal(visible("\x1b[2J\r\x07x\ty"), "⟦U+001B⟧[2J⟦U+000D⟧⟦U+0007⟧x    y")
  assert.equal(visible("שלום"), "⟦U+05E9⟧⟦U+05DC⟧⟦U+05D5⟧⟦U+05DD⟧")
  assert.equal(visible("שלום", { prose: true }), "שלום")
  const shown = visible("x\u200by")
  assert.equal(visible(shown), shown)
})

test("rule 4: nothing from a run reaches a screen unwritten", () => {
  const inputs = {
    goal: HIDDEN, approval: "ask", permissions: "ask", max_agents: 2,
    planner_model: HIDDEN, builder_model: HIDDEN, reviewer_model: HIDDEN,
  }
  const texts = [
    planText(run.plan), resultText(run), questionText(run, run.requests[0]), stateText(run),
    runLines(run).map((line) => line.text).join("\n"),
    runRows({ runs: [run] }).map((row) => `${row.title} ${row.detail}`).join("\n"),
    startText(inputs), clearText([run]), stopOptions({ ...run, state: "building",
      agents: [{ ...run.agents[0], state: "working" }] }).map((option) => option.title).join("\n"),
  ]
  for (const text of texts) {
    assert.doesNotMatch(text, /[\x00-\x09\x0b-\x1f\u202e\u200b]/u, text.slice(0, 80))
  }
  assert.match(texts[1], /evil⟦U\+202E⟧gpj\.sh⟦U\+001B⟧/)
  // Multi-line text cannot start a line of its own.
  assert.match(texts[2], /^ {2}\| rm x$/m)
  // What is typed is tidied before it is shown, so that it is what is sent.
  assert.equal(normalize("a\r\nb\rc\td\x1b\u200be"), "a\nb\nc    de")
  assert.equal(textProblem("  \n ", 10), "empty")
  assert.equal(textProblem("é".repeat(6), 10), "long")
  assert.equal(textProblem("é".repeat(5), 10), "")
})

// ---- rule 5: no reflex ----------------------------------------------------------

const source = (name) => readFileSync(new URL(`../src/oc_box/${name}`, import.meta.url), "utf8")

test("rule 5: lists start on the harmless entry, and there is no confirm dialog", () => {
  assert.equal(confirmOptions("Keep it", "Discard", "gone")[0].value, "keep")
  const working = { ...run, state: "building", agents: [{ ...run.agents[0], state: "working" }] }
  assert.deepEqual(stopOptions(working).map((option) => option.value), ["keep", "run", "agent:t1"])
  assert.equal(APPROVAL_OPTIONS[0].value, "ask")
  assert.equal(PERMISSION_OPTIONS[0].value, "ask")
  assert.deepEqual(AGENT_OPTIONS.map((option) => option.value), [1, 2, 3, 4])
  assert.doesNotMatch(source("factory_tui.tsx"), /dialog\.confirm/)
})

test("rule 5: the screens never apply or recover; they ask the host to confirm", async () => {
  for (const name of ["factory_tui.tsx", "factory_tui_rules.mjs"]) {
    assert.doesNotMatch(source(name), /"(orch_apply|orch_recover|orch_shutdown)"|ack_flags|ack_findings/, name)
  }
  const sent = []
  const ask = async (action, payload, options) => {
    sent.push({ action, payload, ...options })
    return { ok: true, data: { ok: true } }
  }
  await applyRun(ask, run, "g1")
  assert.deepEqual(sent, [{ action: "apply", payload: { run_id: run.id, head: run.result.head },
    generation: "g1", timeout: APPLY_TIMEOUT }])
  const allowed = { ...run, result: { ...run.result, apply: { allowed: true, needs: ["flags"], blockers: [] } } }
  assert.ok(appliable(allowed))
  for (const no of [run, { ...allowed, state: "applying" }, { ...allowed, recoverable: true },
    { ...allowed, result: null }]) {
    assert.ok(!appliable(no))
  }
  for (const code of ["confirm-paused", "confirm-off", "confirm-unavailable", "confirm-too-large"]) {
    assert.doesNotMatch(refusedText(code), /Factory refused that/, code)
  }
  // Any answer from the host means its screen is gone; no answer does not.
  for (const code of [undefined, "declined", "confirm-paused", "unverified"]) assert.ok(confirmationGone({ code }))
  assert.ok(!confirmationGone({ code: "channel" }))
})

// ---- rule 6: chrome is one row --------------------------------------------------

test("rule 6: no text on a screen wraps by itself", () => {
  const texts = source("factory_tui.tsx").match(/<text\b[^>]*>/g)
  assert.ok(texts.length >= 3)
  for (const tag of texts) assert.match(tag, /wrapMode="none"/)
})

test("counts, states and lost titles are worded as they are", () => {
  assert.equal(stateText({ state: "stopped", reason: null, paused: false }), "Stopped.")
  assert.deepEqual([counted(1, "file"), counted(2, "file"), counted(0, "agent")], ["1 file", "2 files", "0 agents"])
  const slots = { used: 0, total: 4 }
  assert.equal(headerText({ attention: 1, slots }), "1 needs you · 0/4 agent slots")
  assert.equal(headerText({ attention: 2, slots }), "2 need you · 0/4 agent slots")
  assert.ok(restored({ id: "F-1", title: "F-1" }) && !restored({ id: "F-1", title: "Greet" }))
})

// ---- what is offered, and how a change is sent ----------------------------------

test("a failed run that keeps its work can be discarded and says what goes", () => {
  const kept = { ...run, state: "failed", reason: "checks", result: null, summary: "Check failed: Unit; changes kept" }
  const old = { ...kept, summary: "A check failed on the combined changes." }
  assert.ok(keepsWork(kept) && !keepsWork(old))
  // Offered while its results are still loading; an older run with none is only removed.
  assert.ok(discardable(kept) && removable(kept))
  assert.ok(!discardable(old) && removable(old))
  assert.equal(stateText(kept), "Check failed: Unit; changes kept. " +
    "They cannot be applied. Discard them when you are done.")
  assert.match(clearText([kept, old]), /· failed · its kept changes go too\n {2}.*· failed\n/)
})

test("a plan says how each check did on the unchanged code", () => {
  const checks = [
    { name: "A", argv: ["true"], baseline: "passed" },
    { name: "B", argv: ["false"], baseline: "failed" },
    { name: "C", argv: ["true"] }, // an older coordinator
  ]
  const text = planText({ ...run.plan, checks })
  assert.match(text, /^ {2}A \(passes on the unchanged code\): true$/m)
  assert.match(text, /^ {2}B \(fails on the unchanged code\): false$/m)
  assert.match(text, /^ {2}C: true$/m)
})

test("a plan gives the original of a replaced or dropped check", () => {
  const checks = [
    { name: "A", argv: ["true"], baseline: "passed", replaced: ["make", "asked for"] },
    { name: "B", argv: ["false"], baseline: "failed", restored: true },
  ]
  const text = planText({ ...run.plan, checks })
  assert.match(text, /^ {4}The planner replaced: make 'asked for'$/m)
  assert.match(text, /^ {4}The planner tried to drop this check, so it stays\.$/m)
})

test("a plan lists what builders get of the workspace's servers, as plain text", () => {
  const setup = {
    servers: [
      { name: HIDDEN, type: "local", program: HIDDEN, variables: ["TOKEN", HIDDEN], project: false },
      { name: "docs", type: "remote", program: "", variables: [], project: false },
      { name: "own", type: "remote", program: "", variables: [], project: true },
    ],
    left_out: [`MCP server x: ${HIDDEN}`], more: 0,
  }
  const text = planText({ ...run.plan, setup })
  assert.match(text, /^MCP servers for builders$/m)
  assert.match(text, /^ {2}own: remote, from the project's config$/m)
  assert.match(text, /^ {2}evil\u27e6U\+202E\u27e7.*: runs evil.* with environment variables TOKEN, evil/m)
  assert.match(text, /^ {2}docs: remote, through Factory's relay$/m)
  assert.match(text, /^Not given to agents \(a change needs a new run\)\n {2}MCP server x: /m)
  assert.ok(!text.includes("\u202e") && !text.includes("\x1b"))
  assert.ok(!planText(run.plan).includes("MCP servers")) // an older coordinator
})

test("an unfinished apply gives the command to recover it on the run screen", () => {
  const unfinished = { ...run, state: "uncertain", recoverable: true }
  const lines = runLines(unfinished)
  const at = lines.findIndex((line) => line.text === `  oc-box factory recover ${run.id}`)
  assert.ok(at > 0)
  assert.match(lines[at - 1].text, /did not finish cleanly\. Recover it from the project folder/)
  assert.deepEqual([lines[at - 1].tone, lines[at].tone], ["warn", "warn"])
  assert.ok(!runLines(run).some((line) => line.text.includes("factory recover")))
})

test("actions are offered only where the coordinator would take them", () => {
  const agent = { id: "t1", role: "builder", state: "working" }
  const of = (state, extra = {}) => ({ ...run, state, agents: [agent], plan: run.plan, ...extra })
  assert.ok(approvable(of("awaiting_plan")) && !approvable(of("building")) &&
    !approvable(of("awaiting_plan", { plan: null })))
  assert.ok(stoppable(of("building")) && !stoppable(of("ready")) && !stoppable(of("applying")))
  assert.ok(discardable(of("ready")) && !discardable(of("building")) && !discardable(of("applied")))
  assert.ok(!discardable(of("ready", { recoverable: true })))
  assert.ok(removable(of("applied")) && !removable(of("ready")) && !removable(of("uncertain")))
  // A finished run that keeps nothing is only removed; an uncertain one stays.
  assert.ok(!discardable(of("stopped", { result: null })) && removable(of("stopped")))
  assert.ok(discardable(of("failed", { result: {} })) && discardable(of("uncertain", { result: null })))
  assert.deepEqual(builders(of("building")), [agent])
  assert.deepEqual(builders(of("ready")), [])
  for (const state of ["done", "failed", "stopped", "finishing"]) {
    assert.deepEqual(builders(of("building", { agents: [{ ...agent, state }] })), [])
  }
  assert.deepEqual(builders(of("building", { agents: [{ ...agent, role: "reviewer" }] })), [])
})

test("a failed agent gets exactly what the coordinator offers", () => {
  const failed = { id: "t1", role: "builder", name: HIDDEN, state: "failed", group: "needs_you",
    latest: "x", attempt: 2, failure: { reason: "agent", text: HIDDEN, no_retry: "" } }
  const other = { id: "t2", role: "builder", name: "Two", state: "working", group: "working", latest: "" }
  const held = { ...run, state: "building", agents: [failed, other],
    offers: [{ action: "retry", agent_id: "t1" }, { action: "drop", agent_id: "t1" }] }
  assert.deepEqual(offeredFor(held, "retry"), [failed])
  assert.deepEqual(stoppableAgents(held), [other, failed])
  assert.deepEqual(stopOptions(held).map((option) => option.value), ["keep", "run", "agent:t2", "agent:t1"])
  const metered = { ...held, usage: { text: "5 of 300 requests" },
    agents: [{ ...failed, usage: { text: "3 requests" } }, other] }
  const texts = runLines(metered).map((line) => line.text)
  assert.ok(texts.includes("Used: 5 of 300 requests") && texts.includes("  3 requests"))
  const older = { ...held, offers: undefined }
  assert.deepEqual([offeredFor(older, "retry"), stoppableAgents(older)], [[], [other]])
  const shown = runLines(held).map((line) => line.text).join("\n")
  assert.match(shown, /Failed \(attempt 2 of 3\): /)
  assert.ok(!shown.includes("\u202e") && !shown.includes("\x1b"))
  const sent = []
  const ask = async (action, payload, options) => (sent.push([action, payload, options.generation]), { ok: true })
  retryAgent(ask, held, failed, "go", "g")
  assert.deepEqual(sent, [["orch_retry_agent", { run_id: held.id, agent_id: "t1", attempt: 3, message: "go" }, "g"]])
})

function fake(replies) {
  const sent = []
  const ask = async (action, payload = {}, options = {}) => {
    sent.push({ action, payload, generation: options.generation })
    return replies.shift() ?? { ok: false, error: "channel" }
  }
  return { ask, sent }
}

test("a change is sent once, with the generation that was read, and never again", async () => {
  for (const [error, uncertain, words] of [
    ["channel", true, UNCONFIRMED_TEXT], ["unverified", true, UNCONFIRMED_TEXT],
    ["rate-limited", false, /Nothing was changed/], ["plan-changed", false, /Read it again/],
    ["something-new", false, /Nothing was changed/],
  ]) {
    const { ask, sent } = fake([{ ok: false, error }])
    const outcome = await write(ask, "orch_stop", { run_id: run.id }, "g1")
    assert.deepEqual(sent, [{ action: "orch_stop", payload: { run_id: run.id }, generation: "g1" }])
    assert.equal(outcome.ok, false)
    assert.equal(outcome.uncertain, uncertain)
    if (typeof words === "string") assert.equal(outcome.text, words)
    else assert.match(outcome.text, words)
  }
})

test("Factory is started only where none answers, and a run is sent once", async () => {
  const snapshot = { ok: true, data: { generation: "f".repeat(32) } }
  const running = fake([snapshot, { ok: true, data: { run_id: "F-1" } }])
  assert.deepEqual(await startRun(running.ask, { goal: "g" }, "0".repeat(32)), { ok: true, data: { run_id: "F-1" } })
  assert.deepEqual(running.sent.map((item) => item.action), ["orch_snapshot", "orch_start"])
  assert.deepEqual(running.sent[1].payload, { request_key: `${"f".repeat(32)}.${"0".repeat(32)}`, goal: "g" })
  assert.equal(running.sent[1].generation, "f".repeat(32))

  const stopped = fake([{ ok: false, error: "unavailable" }, { ok: true, data: { ok: true } }, snapshot])
  assert.equal((await ensureFactory(stopped.ask)).ok, true)
  assert.deepEqual(stopped.sent.map((item) => item.action), ["orch_snapshot", "start", "orch_snapshot"])

  const lost = fake([snapshot])
  const outcome = await startRun(lost.ask, { goal: "g" })
  assert.deepEqual([outcome.uncertain, lost.sent.length], [true, 2])

  for (const reply of [{ ok: false, error: "channel" }, { ok: false, error: "orch-unsupported" }]) {
    const broken = fake([reply])
    assert.equal((await startRun(broken.ask, { goal: "g" })).ok, false)
    assert.deepEqual(broken.sent.map((item) => item.action), ["orch_snapshot"]) // nothing started, nothing sent
  }
})

// ---- paging ---------------------------------------------------------------------

test("prose breaks between words; a word too long for a row is split", () => {
  const rows = (text, diff) => wrapRows(text, 20, { diff }).map((row) => row.text)
  assert.deepEqual(rows("sent to these providers and to no other"),
    ["sent to these ", "\u21b3 providers and to ", "\u21b3 no other"])
  assert.deepEqual(rows(`see ${"x".repeat(30)}`), [`see ${"x".repeat(16)}`, `\u21b3 ${"x".repeat(14)}`])
  assert.deepEqual(rows("sent to these providers", true), ["sent to these provid", "\u21b3 ers"])
  const long = `  | ${"word ".repeat(40)}漢字 ${"y".repeat(50)}  end`
  assert.equal(wrapRows(long, 20).map((row, i) => (i ? row.text.slice(2) : row.text)).join(""), long)
})

test("rows never exceed the width and lose nothing", () => {
  const line = `+${"abcdefghij".repeat(30)}${"漢".repeat(30)}`
  const rows = wrapRows(line, 40, { diff: true })
  const width = (text) => [...text].reduce((sum, char) => sum + (char.codePointAt(0) < 0x80 ? 1 : 2), 0)
  assert.ok(rows.every((row) => width(row.text) <= 40))
  assert.equal(rows.map((row, i) => (i ? row.text.slice(2) : row.text)).join(""), line)
  assert.ok(rows.every((row) => row.kind === "add"))
})

test("a text that grows is wrapped only where it is new", () => {
  const wrap = createWrapper()
  const pages = [`+one ${"x".repeat(90)}`, "-two é\u200b", "", "@@ three", "four"]
  let text = ""
  let first
  for (const page of pages) {
    text = first ? `${text}\n${page}` : page
    const rows = wrap(text, 40, { diff: true })
    assert.deepEqual(rows, wrapRows(text, 40, { diff: true }))
    first ??= rows[0]
    assert.equal(rows[0], first) // the same row, not a new one
  }
  assert.equal(wrap(text, 40, { diff: true }), wrap(text, 40, { diff: true }))
  // Another epoch, width or beginning is wrapped whole.
  assert.notEqual(wrap(text, 40, { diff: true, epoch: 1 })[0], first)
  assert.deepEqual(wrap(text, 20, { diff: true }), wrapRows(text, 20, { diff: true }))
  assert.deepEqual(wrap("other", 40), wrapRows("other", 40))
  assert.deepEqual(wrap("", 40), [])
})

test("a paged text shows whole lines only until its last page", async () => {
  assert.equal(joinPages(["a\nb\nc"], true), "a\nb")
  assert.equal(joinPages(["no newline yet"], true), "")
  assert.equal(joinPages(["a\nb\nc"], false), "a\nb\nc")
  const pages = [{ ok: true, text: "one\ntw", next: 6 }, { ok: false, error: "rate-limited" },
    { ok: true, text: "o\nthree\n", next: null }]
  const asked = []
  const doc = createDocument(async (offset) => { asked.push(offset); return pages.shift() })
  await doc.load()
  assert.deepEqual([doc.text(), doc.more()], ["one", true])
  assert.equal(await doc.load(), "rate-limited") // asked for again, nothing lost
  await doc.load()
  await doc.load()
  assert.deepEqual([doc.text(), doc.more(), asked], ["one\ntwo\nthree", false, [0, 6, 6]])
})

test("pages of another result are not mixed into a diff", async () => {
  const replies = [
    { ok: true, data: { head: "a", text: "one\n", next: 4 } },
    { ok: true, data: { head: "b", text: "other\n", next: null } },
  ]
  const doc = diffPages(async () => replies.shift(), "F-1", "a")
  await doc.load()
  assert.equal(await doc.load(), "changed")
  assert.deepEqual([doc.text(), doc.more()], ["one", true])
})

test("a transcript asks for what comes after the last entry, and stays bounded", async () => {
  const asked = []
  const entry = (seq, text) => ({ seq, kind: "reply", text })
  const replies = [
    [entry(1, "Do it.")], [entry(4, "a\nb")], [], [entry(5, "y".repeat(80))], [entry(6, "z")],
  ]
  const transcript = createTranscript(async (action, payload) => {
    asked.push(payload.offset)
    return { ok: true, data: { entries: replies.shift(), next: null } }
  }, "F-1", "t1", { limit: 120 })
  await transcript.load()
  await transcript.load()
  assert.equal(transcript.text(), "reply\n  | Do it.\n\nreply\n  | a\n  | b")
  const held = transcript.text()
  await transcript.load()
  assert.equal(transcript.text(), held)
  assert.equal(transcript.epoch(), 0)
  await transcript.load() // over the limit: the oldest go
  assert.equal(transcript.epoch(), 1)
  assert.ok(transcript.text().startsWith("(earlier entries are left out)\n\n"))
  assert.doesNotMatch(transcript.text(), /Do it/)
  assert.match(transcript.text(), /y{80}/)
  await transcript.load()
  assert.deepEqual(asked, [0, 2, 5, 5, 6])
  assert.ok(transcript.text().length < 250)
})

// ---- the channel ----------------------------------------------------------------

async function served(reply) {
  const directory = mkdtempSync(join(tmpdir(), "fs-"))
  const name = "a".repeat(32)
  const requests = []
  const server = createServer((socket) => {
    socket.on("error", () => {})
    socket.once("data", (chunk) => {
      const request = JSON.parse(chunk.toString())
      requests.push(request)
      const text = reply(request)
      if (text !== undefined) socket.end(text)
    })
  })
  await new Promise((resolve) => server.listen(join(directory, `${name}.sock`), resolve))
  return {
    ask: createChannel(name, { directory, timeout: 300 }),
    requests,
    close: () => new Promise((resolve) => server.close(() => { rmSync(directory, { recursive: true }); resolve() })),
  }
}

test("the channel sends one read and takes only a well-formed reply", async () => {
  const good = (request) => `${JSON.stringify({ v: 1, id: request.id, ok: true, data: { runs: [] } })}\n`
  const server = await served(good)
  try {
    assert.equal(await answers(server.ask), "")
    assert.deepEqual(server.requests[0], { v: 1, id: 1, action: "orch_snapshot", payload: {}, generation: null })
    await server.ask("orch_stop", { run_id: "F-1" }, { generation: "g1" })
    assert.equal(server.requests[1].generation, "g1")
  } finally {
    await server.close()
  }
  for (const reply of [
    () => "not json\n",
    (request) => `${JSON.stringify({ v: 1, id: request.id + 1, ok: true, data: {} })}\n`,
    (request) => `${JSON.stringify({ v: 1, id: request.id, ok: false, error: "Not A Code" })}\n`,
    (request) => `${JSON.stringify({ v: 1, id: request.id, ok: true, data: null })}\n`,
    () => `${"x".repeat(700 * 1024)}\n`,
    () => "no newline", // then the end
    () => undefined, // no reply at all
  ]) {
    const broken = await served(reply)
    try {
      assert.deepEqual(await broken.ask("orch_snapshot"), { ok: false, error: "channel" })
    } finally {
      await broken.close()
    }
  }
})

test("the screens are offered for an orchestrator that answers or may be started", async () => {
  for (const reply of [
    { ok: false, error: "channel" }, { ok: false, error: "orch-unsupported" },
    { ok: false, error: "unverified" }, { ok: true, data: { ok: true } },
  ]) {
    assert.equal(await answers(async () => reply), reply.ok ? "channel" : reply.error)
  }
  assert.equal(await answers(async () => ({ ok: false, error: "unavailable" })), "")
  assert.equal(await answers(createChannel("b".repeat(32), { directory: "/nonexistent" })), "channel")
  const fn = () => {}
  const context = {
    ui: { router: { register: fn, navigate: fn, current: fn }, dialog: { select: fn, set: fn, prompt: fn } },
    keymap: { layer: fn, mode: { current: fn } },
    renderer: { currentRenderBuffer: { getRealCharBytes: fn } },
  }
  assert.ok(capable(context))
  for (const missing of [
    { ...context, ui: { ...context.ui, router: { current: fn } } },
    { ...context, ui: { ...context.ui, dialog: { select: fn, set: fn } } },
    { ...context, keymap: { layer: fn } },
    { ...context, renderer: {} },
  ]) {
    assert.ok(!capable(missing))
  }
})

test("checks with output and models with variants", () => {
  assert.deepEqual(checksWithOutput(run).map((check) => check.state), ["failed"])
  assert.deepEqual(checksWithOutput({ result: null }), [])
  const models = modelList([
    { model: "a/x", label: "X", supported: true }, { model: "a/x#high", label: "X (high)", supported: true },
    { model: "a/x#odd", label: "X (odd)", supported: false }, { model: "a/y", label: "Y", supported: false },
  ])
  assert.deepEqual(models.map((item) => [item.id, item.supported, item.variants]), [["a/x", true, ["high"]], ["a/y", false, []]])
})

// ---- questions, required checks, replies and a fix round's form -------------------

test("a planner's question is read whole, and is answered with text or skipped", () => {
  const request = { ...run.requests[0], agent_id: "planner", kind: "question", action: "question", resources: [],
    patterns: [], message: `Which port ${HIDDEN}?` }
  const asking = { ...run, agents: [{ ...run.agents[0], id: "planner", role: "planner", name: "Planner" }] }
  assert.deepEqual(answersFor(request), ["once", "deny"])
  const text = questionText(asking, request)
  assert.match(text, /^Planner asks:\n {2}\| Which port evil\u27e6U\+202E\u27e7.*\?\nAnswer it with text, or skip it\.$/)
  assert.doesNotMatch(text, /would also allow|refused for now/)
  assert.match(questionTitle(asking, request), /^Planner asks: Which port evil\u27e6/)
  assert.ok(runLines({ ...asking, requests: [request] }).some((line) => line.text.startsWith("  Planner asks: Which")))
})

test("the user's checks, a revision's removals and the agents' replies are said", () => {
  const checks = [
    { name: "Mine", argv: ["make"], baseline: "failed", required: true },
    { name: "Also", argv: ["true"], baseline: "passed", required: true },
  ]
  const plan = planText({ ...run.plan, checks, dropped: [{ name: HIDDEN, argv: ["sh", "-c", HIDDEN] }] })
  assert.ok(plan.includes(`  Mine (yours) (fails on the unchanged code): make\n    ${REQUIRED_FAILS_TEXT}\n`))
  assert.match(plan, /^ {2}Also \(yours\) \(passes on the unchanged code\): true$/m)
  assert.equal(plan.split(REQUIRED_FAILS_TEXT).length, 2)
  assert.match(plan, /^ {2}Removed by a revision: evil\u27e6U\+202E\u27e7/m)
  const result = { ...run.result, flags: [{ path: "a", category: "required-check" }],
    checks: [{ name: "Mine", argv: [], state: "passed", baseline: "failed", required: true }],
    replies: [{ agent_id: "t1", name: HIDDEN, text: `Done.\nChecks\n${HIDDEN}` }] }
  const text = resultText({ ...run, result })
  assert.match(text, /^ {2}! a · protected by your required check$/m)
  assert.match(text, /^ {2}Mine \(yours\): passed · on the base commit: failed$/m)
  assert.match(text, new RegExp("\nFinal replies of the agents: their own claims, not checked\n {2}t1 evil.*\n" +
    " {2}\\| Done\\.\n {2}\\| Checks\n"))
  for (const shown of [plan, text]) assert.ok(!shown.includes("\u202e") && !shown.includes("\x1b"))
  assert.ok(runLines({ ...run, result }).some((line) => line.text.endsWith("Mine (yours) passed")))
  assert.match(clearText([run]), new RegExp(`${REPORTS_KEPT_TEXT}$`))
})

test("the further start options are off until chosen, and are read before the start", () => {
  const off = { reviewer2: "", web: false, askFirst: false }
  assert.deepEqual(startOptions("a/x", off), {})
  assert.deepEqual(startOptions("a/x", { ...off, reviewer2: "a/x" }), {})
  const sent = startOptions("a/x", { reviewer2: "a/y#high", web: true, askFirst: true })
  assert.deepEqual(sent, { reviewer2_model: "a/y#high", reviewer_web: true, ask_first: true })
  assert.deepEqual(runOptions(off).map((option) => option.value), ["", "reviewer2", "web", "askFirst"])
  assert.match(runOptions(off)[1].title, /same as the first/)
  const inputs = { goal: "g", approval: "ask", permissions: "ask", max_agents: 2, planner_model: "a/x",
    builder_model: "a/x", reviewer_model: "a/x" }
  const said = startText({ ...inputs, ...sent })
  assert.ok(said.includes(`\nSecond reviewer: a/y#high. ${REVIEWER2_TEXT}\n${REVIEWER_WEB_TEXT}\n`))
  assert.match(said, /ask you questions/)
  assert.doesNotMatch(startText(inputs), /Second reviewer|web pages|ask you/)
  const shown = runLines({ ...run, models: { reviewer2: HIDDEN }, reviewer_web: true }).map((line) => line.text)
  assert.ok(shown.includes(REVIEWER_WEB_TEXT))
  assert.ok(shown.some((line) => line.startsWith("Second reviewer: evil\u27e6") && line.endsWith(REVIEWER2_TEXT)))
  assert.ok(!runLines(run).some((line) => line.text.includes("web pages")))
})

test("comments are read as the command line reads them", () => {
  const [comments, problem] = parseComments("a.py:12: Why? \n\n a:old:3: gone\nREADME.md: too: long ")
  assert.equal(problem, "")
  assert.deepEqual(comments, [
    { path: "a.py", side: "new", line: 12, text: "Why?" },
    { path: " a", side: "old", line: 3, text: "gone" },
    { path: "README.md", side: "new", line: null, text: "too: long" },
  ])
  assert.deepEqual(comments.map(commentLine), ["a.py:12: Why?", " a:old:3: gone", "README.md: too: long"])
  for (const bad of ["no colon", "a.py:0:x", "a.py: ", "", "a: b\n".repeat(13), `a: ${"é".repeat(251)}`,
    `${"p".repeat(201)}: x`]) {
    const [none, why] = parseComments(bad)
    assert.ok(none === null && why, bad.slice(0, 20))
  }
  const options = commentOptions(comments)
  assert.deepEqual(options.map((option) => option.value), [-1, 3, 0, 1, 2])
  assert.equal(commentOptions([])[0].title, "Continue without comments")
})

test("a fix round takes ticked findings and comments, and sends an unused request whole", async () => {
  const finding = (path, line) => ({ path, line, text: HIDDEN })
  const result = { ...run.result, reviews: [
    { agent_id: "r1", decision: "approve", notes: "", findings: [finding("a", 1)] },
    { agent_id: "r2", decision: "changes-requested", notes: "", findings: [finding("b", 0), finding(HIDDEN, 2)] },
  ] }
  assert.deepEqual(numberedFindings(result).map((item) => pickKey(item.pick)), ["r1:1", "r2:1", "r2:2"])
  const options = findingOptions(result, new Set(["r2:1"]))
  assert.deepEqual(options.map((option) => option.value), ["", "r1:1", "r2:1", "r2:2"])
  assert.deepEqual(options.slice(0, 3).map((option) => option.title),
    ["Continue with 1 finding", "[ ] r1:1 a:1", "[x] r2:1 b"])
  for (const option of options) assert.doesNotMatch(`${option.title}${option.description ?? ""}`, /[\n\x1b\u202e]/)
  assert.equal(unusedRequest(result), undefined)
  assert.equal(unusedRequest({ ...result, unused_message: "" }), undefined)
  const unused = unusedRequest({ ...result, unused_message: "Be brief.\nReally.",
    unused_comments: [{ path: "a", side: "old", line: 4, text: "Keep it." }],
    unused_findings: [{ agent_id: "r2", number: 2 }] })
  assert.equal(requestSummary(unused), "1 comment · findings r2:2 · Be brief. Really.")
  const text = resultText({ ...run, result: { ...result, unused_message: unused.message,
    unused_comments: unused.comments, unused_findings: unused.findings } })
  assert.match(text, /not in these changes\n {2}\| Be brief\.\n {2}\| Really\.\n {2}\| a:old:4: Keep it\.\n {2}\| Finding r2:2\n/)
  const sent = []
  const ask = async (action, payload) => (sent.push([action, payload]), { ok: true })
  await fixRun(ask, { ...run, round: { number: 1 } }, unused, "g")
  await fixRun(ask, run, { message: "Go.", comments: [], findings: [] }, "g")
  const of = (round) => ({ run_id: run.id, head: run.result.head, round })
  assert.deepEqual(sent, [["orch_fix", { ...of(2), ...unused }], ["orch_fix", { ...of(1), message: "Go." }]])
})

// ---- the /factory command itself ------------------------------------------------

const stubs = {
  "@opencode/plugin/tui": "export const Plugin = { define: (value) => value }",
  "@opencode/plugin/rpc": "export const Rpc = { define: (value) => value }",
  "solid-js": "export const createEffect = () => {}, createSignal = () => [], onCleanup = () => {}, untrack = (f) => f()",
  "./factory_tui.tsx": `export function install(context, options) {
    const stub = globalThis.factoryScreens
    stub.installed = options
    if (stub.fail === "install") return undefined
    return { open: (id) => stub.open(id), close: () => { stub.closed = true } }
  }`,
}

// Runs /factory as OpenCode would, with `stub` as the screens: what was said.
async function factoryCommand(channel, stub, { without } = {}) {
  const hooks = nodeModule.registerHooks({
    resolve(specifier, context, next) {
      if (specifier === "./factory_tui.tsx" && stub.fail === "import") throw new Error("cannot load")
      return specifier in stubs ? { url: `stub:${specifier}`, shortCircuit: true } : next(specifier, context)
    },
    load(url, context, next) {
      return url.startsWith("stub:")
        ? { format: "module", source: stubs[url.slice(5)], shortCircuit: true }
        : next(url, context)
    },
  })
  const environment = { ...process.env }
  const tty = process.stdout.isTTY
  const toasts = []
  const commands = []
  try {
    for (const key of Object.keys(process.env)) if (key.startsWith("OC_BOX_")) delete process.env[key]
    Object.assign(process.env, { OC_BOX_FACTORY_TUI: "1", OC_BOX_CONTAINER: "1" })
    if (channel !== undefined) process.env.OC_BOX_FACTORY_UI = channel
    globalThis.factoryScreens = stub
    process.stdout.isTTY = true
    const { default: plugin } = await import(`../src/oc_box/ui_state_tui.js?${Math.random()}`)
    const context = {
      keymap: { layer: (factory) => commands.push(...factory().commands) },
      ui: {
        router: { current: () => ({ type: "session", sessionID: "ses_root" }) },
        toast: { show: (toast) => toasts.push(toast) },
      },
      data: {
        session: { get: () => ({ id: "ses_root", location: { directory: "/p" }, time: { created: 1 } }) },
        location: { default: () => ({ directory: "/p" }) },
      },
    }
    if (without) delete context[without]
    const stop = plugin.setup(context)
    const command = commands.find((item) => item.id === "oc-box.factory.open")
    const value = await command?.run()
    await stop?.() // the other add-ons' timers
    return { toasts: toasts.map((toast) => toast.message), command, value }
  } finally {
    process.stdout.isTTY = tty
    process.env = environment
    hooks.deregister()
  }
}

const hooked = typeof nodeModule.registerHooks === "function"
const INSTEAD = "\nUse 'oc-box tui' or 'oc-box factory' on your computer."

test("without a channel /factory says the screens are off", { skip: !hooked }, async () => {
  for (const channel of [undefined, "", "not-a-name", "../../x"]) {
    const stub = { open: async () => "" }
    const { toasts } = await factoryCommand(channel, stub)
    assert.deepEqual(toasts, [`Factory's screens are off in this window.${INSTEAD}`])
    assert.equal(stub.installed, undefined)
  }
})

test("with a channel the screens open, or /factory says why not", { skip: !hooked }, async () => {
  const name = "c".repeat(32)
  const shown = { open: async () => "" }
  const opened = await factoryCommand(name, shown)
  assert.deepEqual([opened.toasts, opened.value], [[], undefined])
  assert.deepEqual(shown.installed, { name })
  for (const [stub, said] of [
    [{ open: async () => "orch-unsupported" }, /older release\.\nRun 'oc-box stop'/],
    [{ open: async () => "channel" }, /cannot be reached from this window\./],
    [{ open: async () => { throw new Error("broken") } }, /cannot be reached from this window\./],
    [{ fail: "install" }, /This OpenCode version cannot show Factory's screens\./],
    [{ fail: "import" }, /This OpenCode version cannot show Factory's screens\./],
  ]) {
    const { toasts } = await factoryCommand(name, stub)
    assert.equal(toasts.length, 1, String(said))
    assert.match(toasts[0], said)
    assert.match(toasts[0], /on your computer/)
  }
})

test("an OpenCode that cannot take the command says so once", { skip: !hooked }, async () => {
  for (const without of ["keymap", "data"]) {
    const { toasts, command } = await factoryCommand(undefined, {}, { without })
    assert.equal(command, undefined)
    assert.deepEqual(toasts, [`This OpenCode version cannot offer /factory.${INSTEAD}`])
  }
})


// ---- alerts ----------------------------------------------------------------------

const counts = (generation, changes = {}) =>
  ({ ok: true, data: { generation, counts: { waiting: 0, ready: 0, failed: 0, uncertain: 0, ...changes } } })
const gone = { ok: false, error: "unavailable" }

test("alerts: the first answer is the baseline, then one sentence per increase", () => {
  let next = newAlerts(undefined, counts("g1", { ready: 3 }))
  assert.deepEqual(next.texts, [])
  next = newAlerts(next.seen, counts("g1", { ready: 3 }))
  assert.deepEqual(next.texts, [])
  next = newAlerts(next.seen, counts("g1", { ready: 5, waiting: 1 }))
  assert.deepEqual(next.texts, [ALERTS.waiting, ALERTS.ready])
  // A refusal, an older coordinator or a broken channel changes nothing.
  for (const error of ["rate-limited", "invalid", "channel", "unavailable"]) {
    const same = newAlerts(next.seen, { ok: false, error })
    assert.deepEqual([same.seen, same.texts], [next.seen, []])
  }
  // A later coordinator counts from nothing.
  assert.deepEqual(newAlerts(next.seen, counts("g2", { failed: 1 })).texts, [ALERTS.failed])
})

test("alerts: a coordinator started after the window counts from nothing", () => {
  const none = newAlerts(undefined, gone)
  assert.deepEqual(newAlerts(none.seen, counts("g1", { waiting: 1 })).texts, [ALERTS.waiting])
  assert.deepEqual(newAlerts(newAlerts(undefined, { ok: false, error: "channel" }).seen,
    counts("g1", { waiting: 1 })).texts, [])
})

test("alerts: off drops the baseline, so turning it on repeats nothing", () => {
  let next = newAlerts(undefined, counts("g1"))
  next = newAlerts(next.seen, { ok: true, data: { generation: "g1", counts: null } })
  assert.deepEqual([next.seen, next.texts], [undefined, []])
  assert.deepEqual(newAlerts(next.seen, counts("g1", { ready: 4 })).texts, [])
})

async function watching(replies, options = {}, attention = true) {
  const toasts = []
  const notices = []
  const context = {
    ui: { toast: { show: (toast) => toasts.push(toast) } },
    ...(attention ? { attention: { notify: async (notice) => notices.push(notice) } } : {}),
  }
  const asked = []
  const ask = async (action) => { asked.push(action); return replies.shift() ?? gone }
  const watch = watchAlerts(context, ask, { ...options, every: 3600000 })
  await new Promise((resolve) => setImmediate(resolve))
  while (replies.length) await watch.tick()
  watch.stop()
  return { toasts, notices, asked }
}

test("alerts: a toast and the terminal's own notification, with fixed words", async () => {
  const { toasts, notices, asked } = await watching([counts("g1"), counts("g1", { uncertain: 1 })])
  assert.deepEqual(toasts, [{ title: "oc-box Factory", message: ALERTS.uncertain, variant: "info" }])
  assert.deepEqual(notices,
    [{ title: "oc-box Factory", message: ALERTS.uncertain, notification: { when: "blurred" } }])
  assert.deepEqual(asked, ["orch_alerts", "orch_alerts"])
})

test("alerts: no toast over the Factory screens, and none needed without attention", async () => {
  const covered = await watching([counts("g1"), counts("g1", { ready: 1 })], { covering: () => true })
  assert.deepEqual([covered.toasts, covered.notices.length], [[], 1])
  const bare = await watching([counts("g1"), counts("g1", { ready: 1 })], {}, false)
  assert.deepEqual(bare.toasts.map((toast) => toast.message), [ALERTS.ready])
})

test("alerts: nothing is asked while the host's apply screen holds the channel", async () => {
  const asked = []
  const watch = watchAlerts({ ui: {} }, async (action) => asked.push(action), { busy: () => true, every: 3600000 })
  await watch.tick()
  watch.stop()
  assert.deepEqual(asked, [])
})

test("alerts: a client that fails on either surface is left alone", async () => {
  const context = {
    ui: { toast: { show: () => { throw new Error("no toasts") } } },
    attention: { notify: async () => { throw new Error("no terminal") } },
  }
  const replies = [counts("g1"), counts("g1", { failed: 1 })]
  const watch = watchAlerts(context, async () => replies.shift() ?? gone, { every: 3600000 })
  await new Promise((resolve) => setImmediate(resolve))
  await watch.tick()
  watch.stop()
  assert.equal(replies.length, 0)
})

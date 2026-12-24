// node --test tests/opencode_factory_screens.test.mjs
import assert from "node:assert/strict"
import { mkdtempSync, rmSync } from "node:fs"
import * as nodeModule from "node:module"
import { createServer } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import {
  answers, capable, channelName, checksWithOutput, cover, createChannel, createDocument,
  createTranscript, diffPages, DWELL_MS, joinPages, modelList, noticeUp, planText, questionsText, resultText,
  revisionKey, runLines, runRows, stateText, track, visible, wrapRows,
} from "../src/oc_box/factory_tui_rules.mjs"

test("invisible, control and right-to-left characters are written out", () => {
  assert.equal(visible("a\u202eb\u200bc\u00a0d\u3164"), "a⟦U+202E⟧b⟦U+200B⟧c⟦U+00A0⟧d⟦U+3164⟧")
  assert.equal(visible("\x1b[2J\r\x07x\ty"), "⟦U+001B⟧[2J⟦U+000D⟧⟦U+0007⟧x    y")
  assert.equal(visible("שלום"), "⟦U+05E9⟧⟦U+05DC⟧⟦U+05D5⟧⟦U+05DD⟧")
  assert.equal(visible("שלום", { prose: true }), "שלום")
  const shown = visible("x\u200by")
  assert.equal(visible(shown), shown)
})

test("rows never exceed the width and lose nothing", () => {
  const line = `+${"abcdefghij".repeat(30)}${"漢".repeat(30)}`
  const rows = wrapRows(line, 40, { diff: true })
  const width = (text) => [...text].reduce((sum, char) => sum + (char.codePointAt(0) < 0x80 ? 1 : 2), 0)
  assert.ok(rows.every((row) => width(row.text) <= 40))
  assert.equal(rows.map((row, i) => (i ? row.text.slice(2) : row.text)).join(""), line)
  assert.ok(rows.every((row) => row.kind === "add"))
})

test("only rows that stayed up, in order and uncovered, count as seen", () => {
  assert.equal(cover(0, 0, 20, 100), 20)
  assert.equal(cover(20, 80, 20, 100), 20) // jumped to the end
  assert.equal(cover(90, 85, 20, 100), 100)
  const at = (now, extra = {}) => ({ top: 0, width: 80, height: 20, total: 50, now, covered: false, ...extra })
  let seen = track(undefined, at(0))
  assert.equal(seen.high, 0)
  seen = track(seen, at(DWELL_MS - 1))
  assert.equal(seen.high, 0)
  seen = track(seen, at(DWELL_MS))
  assert.equal(seen.high, 20)
  seen = track(seen, at(500, { top: 19 })) // moved: waits again
  seen = track(seen, at(501, { top: 19 }))
  assert.equal(seen.high, 20)
  // A dialog or a notice covers them; they must stay up again afterwards.
  seen = track(seen, at(900, { top: 19, covered: true }))
  assert.equal(seen.high, 20)
  seen = track(seen, at(900 + DWELL_MS - 1, { top: 19 }))
  assert.equal(seen.high, 20)
  seen = track(seen, at(900 + DWELL_MS, { top: 19 }))
  assert.equal(seen.high, 39)
  // Rows that arrive under a still screen wait like any others.
  let empty = track(undefined, at(0, { total: 0 }))
  empty = track(empty, at(1000))
  assert.equal(empty.high, 0)
  assert.equal(track(empty, at(1000 + DWELL_MS)).high, 20)
  assert.equal(track(seen, at(2000, { width: 60 })).high, 0) // a resize
  globalThis[Symbol.for("oc-box.toast-until")] = 5000
  assert.ok(noticeUp(4999) && !noticeUp(5000))
  delete globalThis[Symbol.for("oc-box.toast-until")]
  assert.ok(!noticeUp(0))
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

test("a transcript asks for what comes after the last entry", async () => {
  const asked = []
  const replies = [
    { ok: true, data: { entries: [{ seq: 1, kind: "prompt", text: "Do it." }], next: null } },
    { ok: true, data: { entries: [{ seq: 4, kind: "reply", text: "a\nb" }], next: null } },
  ]
  const transcript = createTranscript(async (action, payload) => { asked.push(payload.offset); return replies.shift() }, "F-1", "t1")
  await transcript.load()
  await transcript.load()
  assert.deepEqual(asked, [0, 2])
  assert.equal(transcript.text(), "prompt\n  | Do it.\n\nreply\n  | a\n  | b")
})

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
    assert.equal(await answers(server.ask), true)
    assert.deepEqual(server.requests[0], { v: 1, id: 1, action: "orch_snapshot", payload: {}, generation: null })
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

test("the screens are offered only for an orchestrator that answers", async () => {
  for (const reply of [
    { ok: false, error: "channel" }, { ok: false, error: "unavailable" },
    { ok: false, error: "orch-unsupported" }, { ok: true, data: { ok: true } },
  ]) {
    assert.equal(await answers(async () => reply), false)
  }
  assert.equal(await answers(createChannel("b".repeat(32), { directory: "/nonexistent" })), false)
  assert.ok(channelName("0".repeat(32)) && !channelName("../x") && !channelName(undefined))
  const fn = () => {}
  const context = {
    ui: { router: { register: fn, navigate: fn, current: fn }, dialog: { select: fn, set: fn } },
    keymap: { layer: fn, mode: { current: fn } },
  }
  assert.ok(capable(context))
  for (const missing of [
    { ...context, ui: { ...context.ui, router: { current: fn } } },
    { ...context, ui: { ...context.ui, dialog: {} } },
    { ...context, keymap: { layer: fn } },
  ]) {
    assert.ok(!capable(missing))
  }
})

const HIDDEN = "evil\u202egpj.sh\x1b[2J"
const run = {
  id: "F-0000000000000001", title: HIDDEN, state: "ready", group: "needs_you", paused: false,
  reason: null, recoverable: false, permissions: "ask", max_agents: 2, truncated: false,
  summary: HIDDEN, warnings: ["uncommitted", HIDDEN],
  stages: ["plan", "build", "combine", "verify", "apply"].map((id) => ({ id, state: "done", detail: HIDDEN })),
  agents: [{ id: "t1", role: "builder", name: HIDDEN, state: "done", group: "done", latest: HIDDEN }],
  requests: [{ id: "q1", agent_id: "t1", kind: "permission", action: "shell", resources: [`echo ${HIDDEN}\nrm x`],
    patterns: [HIDDEN], host: "", message: HIDDEN, held: true }],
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

test("nothing from a run reaches a screen unwritten", () => {
  const texts = [
    planText(run.plan), resultText(run), questionsText(run), stateText(run),
    runLines(run).map((line) => line.text).join("\n"),
    runRows({ runs: [run] }).map((row) => `${row.title} ${row.detail}`).join("\n"),
  ]
  for (const text of texts) {
    assert.doesNotMatch(text, /[\x00-\x09\x0b-\x1f\u202e\u200b]/u, text.slice(0, 80))
  }
  assert.match(texts[1], /evil⟦U\+202E⟧gpj\.sh⟦U\+001B⟧/)
  // Multi-line text cannot start a line of its own.
  assert.match(texts[2], /^ {2}\| rm x$/m)
})

test("a text read earlier is told apart once its source changed", () => {
  const other = { ...run, plan: { ...run.plan, revision: 2 }, result: { ...run.result, head: "c".repeat(40) },
    requests: [], notes: [...run.notes, { seq: 4 }] }
  for (const kind of Object.keys(revisionKey)) {
    assert.notEqual(revisionKey[kind](run), revisionKey[kind](other), kind)
  }
})

test("checks with output and models with variants", () => {
  assert.deepEqual(checksWithOutput(run).map((check) => check.state), ["failed"])
  assert.deepEqual(checksWithOutput({ result: null }), [])
  const models = modelList([
    { model: "a/x", label: "X", supported: true }, { model: "a/x#high", label: "X (high)", supported: true },
    { model: "a/y", label: "Y", supported: false },
  ])
  assert.deepEqual(models.map((item) => [item.id, item.supported, item.variants]), [["a/x", true, ["high"]], ["a/y", false, []]])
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

async function factoryCommand(channel, stub) {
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
  const write = process.stdout.write
  const tty = process.stdout.isTTY
  const written = []
  const commands = []
  try {
    for (const key of Object.keys(process.env)) if (key.startsWith("OC_BOX_")) delete process.env[key]
    Object.assign(process.env, { OC_BOX_FACTORY_TUI: "1", OC_BOX_CONTAINER: "1" })
    if (channel !== undefined) process.env.OC_BOX_FACTORY_UI = channel
    globalThis.factoryScreens = stub
    process.stdout.isTTY = true
    const { default: plugin } = await import(`../src/oc_box/ui_state_tui.js?${Math.random()}`)
    const stop = plugin.setup({
      keymap: { layer: (factory) => commands.push(...factory().commands) },
      ui: { router: { current: () => ({ type: "session", sessionID: "ses_root" }) }, toast: {} },
      data: {
        session: { get: () => ({ id: "ses_root", location: { directory: "/p" }, time: { created: 1 } }) },
        location: { default: () => ({ directory: "/p" }) },
      },
    })
    await new Promise((resolve) => setTimeout(resolve, 100))
    const command = commands.find((item) => item.id === "oc-box.factory.open")
    // Only the signal is caught: the test runner reports over stdout too. A false
    // return, which must not reach the command's caller, is what a full pipe gives.
    process.stdout.write = function (text, ...rest) {
      if (typeof text !== "string" || !text.includes("oc-box-factory")) return write.call(this, text, ...rest)
      written.push(text)
      return false
    }
    const returned = command.run()
    const atOnce = [...written]
    const value = await returned
    await new Promise((resolve) => setTimeout(resolve, 20))
    return { written, atOnce, returned, value, stop }
  } finally {
    process.stdout.write = write
    process.stdout.isTTY = tty
    process.env = environment
    hooks.deregister()
  }
}

const FRAME = "\x1b]778;oc-box-factory:v1:open:ses_root\x07"
const hooked = typeof nodeModule.registerHooks === "function"

test("without a channel /factory is exactly the menu signal", { skip: !hooked }, async () => {
  for (const channel of [undefined, "", "not-a-name", "../../x"]) {
    const stub = { open: async () => true }
    const { written, atOnce, returned } = await factoryCommand(channel, stub)
    assert.deepEqual(written, [FRAME])
    assert.deepEqual(atOnce, [FRAME])
    // Sent at once, and the key is not passed on: the command returns nothing.
    assert.equal(returned, undefined)
    assert.equal(stub.installed, undefined)
  }
})

test("with a channel the screens open, or the menu does", { skip: !hooked }, async () => {
  const name = "c".repeat(32)
  const shown = { open: async () => true }
  let outcome = await factoryCommand(name, shown)
  assert.deepEqual(outcome.written, [])
  assert.equal(outcome.value, undefined)
  assert.equal(shown.installed.name, name)
  shown.installed.openMenu("ses_other") // what `m` on a screen does
  for (const stub of [
    { open: async () => false }, // no coordinator, an older one, or no answer
    { open: async () => { throw new Error("broken") } },
    { fail: "install" }, // the plugin API lacks something
    { fail: "import" }, // an OpenCode that cannot load the screens
  ]) {
    outcome = await factoryCommand(name, stub)
    assert.deepEqual(outcome.written, [FRAME], Object.keys(stub).join())
  }
})

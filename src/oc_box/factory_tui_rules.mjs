// The Factory screens inside OpenCode: everything that needs no OpenCode, so it
// runs under `node --test`. What they read and change goes over the channel to
// the host, which refuses what it does not offer.

import { randomUUID } from "node:crypto"
import { connect } from "node:net"

export const DIRECTORY = "/run/oc-box-factory-ui" // as factory_ui_relay.py
export const REPLY_LIMIT = 600 * 1024
export const DWELL_MS = 150 // how long rows must stay up before they count
export const ARM_MS = 1000 // after the last row, before a key may allow anything
export const WRITE_TIMEOUT = 60000 // starting Factory takes a while
export const APPLY_TIMEOUT = 4 * 60 * 60 * 1000 // the user reads and types on the host
export const GOAL_BYTES = 4000
export const ANSWER_BYTES = 1000
export const MESSAGE_BYTES = 2000
export const PATH_BYTES = 200
export const COMMENTS = 12 // on diff lines and files, in one fix round
export const COMMENT_BYTES = 500
export const PICKED = 10 // reviewer findings a fix round may be limited to
export const TRANSCRIPT_SHOWN = 512 * 1024 // characters kept of one agent's entries

// ---- the channel ----------------------------------------------------------------

function parseReply(buffer, id) {
  try {
    const reply = JSON.parse(buffer.subarray(0, buffer.indexOf(10)).toString("utf8"))
    if (reply?.v !== 1 || reply.id !== id) return broken
    if (reply.ok === true && reply.data && typeof reply.data === "object") return reply
    if (reply.ok === false && /^[a-z-]{1,40}$/.test(reply.error)) return reply
  } catch {
    // A broken reply reads as no channel.
  }
  return broken
}

const broken = Object.freeze({ ok: false, error: "channel" })

// One request per connection; nothing is sent twice.
export function createChannel(name, { directory = DIRECTORY, timeout = 10000 } = {}) {
  let sequence = 0
  return (action, payload = {}, options = {}) => new Promise((resolve) => {
    const id = sequence = (sequence % 0x7ffffffe) + 1
    const chunks = []
    let size = 0
    let settled = false
    const socket = connect(`${directory}/${name}.sock`)
    const done = (reply) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      socket.destroy()
      resolve(reply)
    }
    const timer = setTimeout(() => done(broken), options.timeout ?? timeout)
    socket.on("error", () => done(broken))
    socket.on("end", () => done(broken))
    socket.on("data", (chunk) => {
      size += chunk.length
      if (size > REPLY_LIMIT) return done(broken)
      chunks.push(chunk)
      if (chunk.includes(10)) done(parseReply(Buffer.concat(chunks), id))
    })
    const generation = options.generation ?? null
    socket.write(`${JSON.stringify({ v: 1, id, action, payload, generation })}\n`)
  })
}

// The screens open where an orchestrator answers, or none runs yet and they can
// start it. "" then, else why not, as a code.
export async function answers(ask) {
  const reply = await ask("orch_snapshot", {}, { timeout: 1500 })
  if (reply.ok) return Array.isArray(reply.data.runs) ? "" : "channel"
  return reply.error === "unavailable" ? "" : reply.error
}

export function capable(context) {
  return typeof context?.ui?.router?.register === "function" &&
    typeof context.ui.router.navigate === "function" &&
    typeof context.ui.router.current === "function" &&
    typeof context.ui.dialog?.select === "function" &&
    typeof context.ui.dialog.set === "function" &&
    typeof context.ui.dialog.prompt === "function" &&
    // Without it nothing could tell whether text to approve was on screen.
    typeof context.renderer?.currentRenderBuffer?.getRealCharBytes === "function" &&
    typeof context.keymap?.layer === "function" &&
    typeof context.keymap.mode?.current === "function"
}

export const ERROR_TEXT = {
  channel: "Factory cannot be reached from here.",
  unavailable: "Factory is not running for this workspace.",
  unverified: "Factory's reply could not be verified.",
  "rate-limited": "Too many requests; trying again.",
  "results-loading": "The run's saved results are still loading.",
  changed: "This has changed since you opened it.",
  "not-found": "That run is no longer listed.",
  "output-lost": "That check's output was not kept after a restart.",
  "orch-unsupported": "This Factory coordinator cannot show runs here.",
}

export const errorText = (code) => ERROR_TEXT[code] ?? "Factory could not answer."

// ---- alerts ---------------------------------------------------------------------

export const ALERT_MS = 5000
export const ALERT_TITLE = "oc-box Factory"
export const ALERTS = { // as factory_alerts.py
  waiting: "A run is waiting for you.",
  ready: "A run is ready to apply.",
  failed: "A run failed.",
  uncertain: "An apply did not finish.",
}

// The sentences one reply of `orch_alerts` adds to what was `seen`, and what to
// compare the next one with. The first answer is only the baseline, and a
// coordinator started later counts from nothing.
export function newAlerts(seen, reply) {
  if (!reply.ok) {
    // No coordinator yet: whatever one counts later is new.
    return { seen: seen ?? (reply.error === "unavailable" ? { counts: {} } : undefined), texts: [] }
  }
  const { generation, counts } = reply.data ?? {}
  if (!counts) return { seen: undefined, texts: [] } // alerts are off
  const before = !seen ? counts : seen.generation === generation ? seen.counts : {}
  const texts = Object.keys(ALERTS).filter((kind) => counts[kind] > (before[kind] ?? 0)).map((kind) => ALERTS[kind])
  return { seen: { generation, counts }, texts }
}

// Poll for alerts while this window lives. `covering` says that a toast would
// cover text that is being read; the terminal's own notification covers none.
export function watchAlerts(context, ask, { covering = () => false, busy = () => false, every = ALERT_MS } = {}) {
  let seen
  let polling = false
  const tick = async () => {
    // While the host asks about an apply, the channel answers nothing else.
    if (polling || busy()) return
    polling = true
    try {
      const next = newAlerts(seen, await ask("orch_alerts"))
      seen = next.seen
      for (const message of next.texts) raise(context, message, covering())
    } finally {
      polling = false
    }
  }
  void tick()
  const timer = setInterval(() => void tick(), every)
  timer.unref?.()
  return { tick, stop: () => clearInterval(timer) }
}

function raise(context, message, covering) {
  try {
    if (!covering) context.ui.toast?.show({ title: ALERT_TITLE, message, variant: "info" })
  } catch {
    // Without toasts there is nowhere to say it.
  }
  try {
    // OpenCode decides by the user's own settings, which have it off by default.
    void context.attention?.notify({ title: ALERT_TITLE, message, notification: { when: "blurred" } })
      ?.catch?.(() => {})
  } catch {
    // An older or different client has no attention API.
  }
}

// ---- changes --------------------------------------------------------------------

export const UNCONFIRMED_TEXT = "Not confirmed: check the run before trying again. Nothing was retried."

// What a refusal says, as the command line does. Nothing was changed.
export const REFUSED_TEXT = {
  unavailable: "Factory is not available for this workspace.",
  invalid: "Invalid Factory request.",
  "request-conflict": "This Factory start request key already belongs to different inputs.",
  "receipt-expired": "This Factory start receipt is no longer available. Check the run list before starting another run.",
  "receipt-capacity": "This Factory coordinator has reached its start receipt limit. Check the run list before starting another run.",
  "orch-limit": "Factory has as many unfinished, unrecovered or kept runs as it allows. Finish, stop, recover or discard one first.",
  "orch-project-model": "The project's config defines or changes the chosen model's endpoint or key, so Factory will not use it. Choose a model from your own setup.",
  "orch-models": "Factory cannot use the chosen models. Choose enabled models that have an API key and whose endpoint and key the project's config does not set.",
  "orch-unsupported": "This Factory coordinator cannot run the orchestrator. Stop it and start Factory again.",
  "orch-outdated": "The running Factory coordinator is from an older release. Run 'oc-box stop' (it interrupts working runs; runs waiting to be applied carry over), open the workspace again and retry. With no run unfinished, 'oc-box factory shutdown' is enough.",
  "orch-restarted": "Factory restarted while you were deciding, so nothing was sent. Check the run and try again.",
  "owner-required": "Open the workspace with 'oc-box start' first.",
  "workspace-stopped": "The workspace container is not running.",
  "not-found": "No matching Factory run was found in this workspace.",
  "plan-changed": "The plan changed or no longer waits for approval. Read it again.",
  "request-gone": "That question no longer waits for an answer.",
  "answer-required": "Type your answer, or deny to skip the question.",
  "revisions-used": "This plan has had all 5 revisions. Approve it or stop the run.",
  "request-hidden": "'run' is not offered for this request, so nothing was allowed. Answer once, or deny.",
  "request-unreadable": "Not all of this request can be shown, so nothing was allowed. It can only be denied.",
  "request-later": "That question is not shown yet. Answer the ones shown first.",
  "agent-finished": "That agent has already finished.",
  "not-retryable": "That task cannot be retried now. Read the run again.",
  "not-offered": "That is not offered for this run now. Read the run again.",
  "message-required": "No check failed and no reviewer asked for changes, so say what to change.",
  "rounds-used": "This run has had both of its fix rounds.",
  "fix-too-long": "That is too long once its unusual characters are written out, so it could not be shown whole. Shorten it.",
  "bad-comment": "A comment names a file or line that is not in this result's diff, or a finding that is not in its reviews. Read the result again.",
  "no-rounds-left": "This run has had all 6 rounds, so no more can be started.",
  "not-stoppable": "This Factory run or agent cannot be stopped or removed now.",
  "loss-changed": "The run keeps changes it did not before. Read it again before deleting it.",
  "not-removable": "Only an applied, discarded, failed or stopped run can be removed. Discard a ready run first, and recover an unfinished apply.",
  "recover-first": "Recover this run's unfinished apply before discarding it. Discarding now would lose the way to recover your files.",
  "results-loading": "The run's saved results are still loading. Try again in a moment.",
  storage: "Factory state could not be verified. Stop Factory and inspect the private state before restarting.",
  "orch-checks": "The workspace's required checks cannot be read, so nothing was started or applied. See 'oc-box factory checks' on the host.",
  "checks-changed": "The required checks changed since this run verified its changes, so they cannot be applied. Start a new run, or restore the checks.",
}

// Why the host's confirmation did not apply. RUN_ID is filled in by the screen.
const BY_COMMAND = "To apply, run 'oc-box factory show RUN_ID' on your computer: it prints the command."
export const APPLY_TEXT = {
  declined: "Nothing was applied.",
  "confirm-paused": "Nothing was applied. Wait half a minute after a refusal, then press y again.",
  "confirm-off": `Confirming is off in this window after three refusals. ${BY_COMMAND}`,
  "confirm-unavailable": `The confirmation could not be shown. ${BY_COMMAND}`,
  "confirm-too-large": `This result is too large to confirm here. ${BY_COMMAND}`,
  "head-mismatch": "This run's result is not the one you read. Read the results again.",
  "apply-outdated": "This Factory was started by an earlier oc-box. Stop the workspace, start it again, then apply.",
  "write-mismatch": "The changes are not the ones you read. Read the results again.",
  "round-mismatch": "A round has run since you read these results. Read them again.",
  "not-appliable": "These changes cannot be applied now. Read the run's results.",
  "ack-required": "Confirm the flagged files, replaced checks, review objections and warnings before applying.",
}
// The host answers an apply once its confirmation is gone, so the next key may
// act. With no answer it may still be up.
export const confirmationGone = (outcome) => outcome.code !== "channel"

export function refusedText(code) {
  if (code === "rate-limited") return "Too many changes at once. Nothing was changed."
  return APPLY_TEXT[code] ?? REFUSED_TEXT[code] ?? "Factory refused that. Nothing was changed."
}

// One change, sent once. Never repeated, whatever becomes of it.
export async function write(ask, action, payload, generation, timeout = WRITE_TIMEOUT) {
  const reply = await ask(action, payload, { generation, timeout })
  if (reply.ok) return { ok: true, data: reply.data }
  // No reply, or one that cannot be trusted: the change may have been made.
  const uncertain = reply.error === "channel" || reply.error === "unverified"
  const text = uncertain ? UNCONFIRMED_TEXT : refusedText(reply.error)
  return { ok: false, code: reply.error, uncertain, text }
}

// The screens never apply: the host shows its own confirmation and applies the
// head named here, if the user types its code there.
export const applyRun = (ask, run, generation) =>
  write(ask, "apply", { run_id: run.id, head: run.result.head }, generation, APPLY_TIMEOUT)

// The snapshot, starting Factory where none runs. Only ever called for a key that
// says it starts it.
export async function ensureFactory(ask) {
  const reply = await ask("orch_snapshot")
  if (reply.ok || reply.error !== "unavailable") return reply
  const started = await ask("start", {}, { timeout: WRITE_TIMEOUT })
  return started.ok ? ask("orch_snapshot") : started
}

export async function startRun(ask, inputs, id = randomUUID().replaceAll("-", "")) {
  const snapshot = await ensureFactory(ask)
  if (!snapshot.ok) return { ok: false, text: refusedText(snapshot.error) } // the run was not sent
  const { generation } = snapshot.data
  return write(ask, "orch_start", { request_key: `${generation}.${id}`, ...inputs }, generation)
}

const UNPRINTABLE = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u

// As factory_orch_protocol.normalize, so that what is shown is what is sent.
export function normalize(value) {
  const tidy = String(value ?? "").replaceAll("\r\n", "\n").replaceAll("\r", "\n").replaceAll("\t", "    ")
  return [...tidy].filter((char) => char === "\n" || !UNPRINTABLE.test(char)).join("")
}

export const textProblem = (text, limit) =>
  (!text.trim() ? "empty" : Buffer.byteLength(text) > limit ? "long" : "")

// ---- untrusted text -------------------------------------------------------------

// What factory_text.visible writes out. The host has already done this; here it is
// a second pass that changes nothing in text escaped there.
const UNREADABLE = /[\p{C}\p{Z}\p{Default_Ignorable_Code_Point}\u2800\uFFFC\u{16FE4}\u{1D159}]/u
// The code points Python's bidirectional classes R, AL and AN cover.
const RIGHT_TO_LEFT = /[\u{5BE}-\u{605}\u{608}\u{60B}\u{60D}\u{61B}-\u{669}\u{66B}-\u{6DD}\u{6E5}-\u{6E6}\u{6EE}-\u{6EF}\u{6FA}-\u{7F5}\u{7FA}-\u{8E2}\u{200F}\u{FB1D}-\u{FB28}\u{FB2A}-\u{FD3D}\u{FD50}-\u{FDC7}\u{FDF0}-\u{FDFC}\u{FE70}-\u{FEFC}\u{10800}-\u{1091B}\u{10920}-\u{10B35}\u{10B40}-\u{10FF6}\u{1E800}-\u{1EEBB}]/u

export function visible(value, { prose = false } = {}) {
  const text = String(value ?? "").replaceAll("\t", "    ")
  if (/^[\x20-\x7e\n]*$/.test(text)) return text
  let out = ""
  for (const char of text) {
    const readable = char === "\n" || char === " " ||
      (!UNREADABLE.test(char) && (prose || !RIGHT_TO_LEFT.test(char)))
    out += readable
      ? char
      : `\u27e6U+${char.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}\u27e7`
  }
  return out
}

const exact = (value) => visible(value)
const words = (value) => visible(value, { prose: true })
const one = (value) => words(value).replaceAll("\n", " ")
const name = (value) => exact(value).replaceAll("\n", " ")
// Multi-line text is indented, so it cannot pose as a line of the screen.
const quote = (value) => words(value).split("\n").map((line) => `  | ${line}`).join("\n")

// ---- rows, paging and what was read ----------------------------------------------

// Anything beyond ASCII counts as two cells: wrapping early is safe, late is not.
const cells = (char) => (char.codePointAt(0) < 0x80 ? 1 : 2)

function kindOf(line, diff) {
  if (!diff) return "text"
  if (/^(diff |index |--- |\+\+\+ |@@)/.test(line)) return "meta"
  if (line.startsWith("+")) return "add"
  if (line.startsWith("-")) return "del"
  return "text"
}

// Every row fits `width` cells, so the screen never clips or re-wraps one. Text
// breaks between words and a diff anywhere, as in the host's confirmation.
export function wrapRows(text, width, { diff = false } = {}) {
  const rows = []
  const limit = Math.max(8, width)
  for (const line of words(text).split("\n")) {
    const kind = kindOf(line, diff)
    if (line.length <= limit && /^[\x20-\x7e]*$/.test(line)) {
      rows.push({ text: line, kind })
      continue
    }
    let row = ""
    let used = 0
    let start = 0 // cells the row begins with
    const next = () => {
      rows.push({ text: row, kind })
      row = "\u21b3 "
      used = start = 3
    }
    for (const piece of diff ? [line] : line.split(/( +)/)) {
      // A word that fits a row of its own is not split.
      if (!diff && used > start && piece[0] !== " ") {
        const size = [...piece].reduce((sum, char) => sum + cells(char), 0)
        if (used + size > limit && 3 + size <= limit) next()
      }
      for (const char of piece) {
        if (used + cells(char) > limit) next()
        row += char
        used += cells(char)
      }
    }
    rows.push({ text: row, kind })
  }
  return rows
}

// The rows of a text that only grows: what was wrapped is kept. A diff can be
// 8 MiB, and it arrives in pages.
export function createWrapper() {
  let done = { key: "", text: "", rows: [] }
  return (text, width, { diff = false, epoch = 0 } = {}) => {
    const key = `${width}:${diff}:${epoch}`
    const grown = key === done.key && done.text !== "" && text.startsWith(done.text) &&
      (text.length === done.text.length || text[done.text.length] === "\n")
    if (!grown) {
      done = { key, text, rows: text ? wrapRows(text, width, { diff }) : [] }
    } else if (text.length > done.text.length) {
      const added = wrapRows(text.slice(done.text.length + 1), width, { diff })
      done = { key, text, rows: done.rows.concat(added) }
    }
    return done.rows
  }
}

export const clampTop = (top, total, height) => Math.max(0, Math.min(top, total - height))

// Rows 0..high-1 have been on screen. A jump past unseen rows adds nothing.
export function cover(high, top, height, total) {
  if (height <= 0 || top > high) return high
  return Math.min(total, Math.max(high, top + height))
}

// What was read of one text. Another width wraps it anew, so it starts over; a
// change of height alone does not, the rows being the same. Rows count only after
// they stayed up with nothing drawn over them. `doneAt` is when the last row of
// the whole text counted.
export function track(seen, { top, width, height, total, epoch = 0, now, more, covered }) {
  const layout = `${width}:${epoch}`
  if (seen?.layout !== layout) return { layout, high: 0, top, height, total, since: now }
  // Rows that have only now come into view must stay up like any others.
  if (top !== seen.top || height !== seen.height || total !== seen.total) {
    const doneAt = total === seen.total ? seen.doneAt : undefined
    return { layout, high: seen.high, top, height, total, since: now, doneAt }
  }
  if (now - seen.since < DWELL_MS) return seen
  const high = cover(seen.high, top, height, total)
  if (high !== seen.high && covered()) return { ...seen, since: now, blocked: true }
  const done = !more && total > 0 && high >= total
  if (high === seen.high && done === (seen.doneAt !== undefined)) return seen
  return { layout, high, top, height, total, since: seen.since, doneAt: done ? seen.doneAt ?? now : undefined }
}

// After the screen was out of sight, rows must stay up and the delay runs again.
export const rearm = (seen, now) =>
  seen && { ...seen, since: now, doneAt: seen.doneAt === undefined ? undefined : now }

// Whether what is on screen in `box` differs from `rows`: a dialog, a toast or
// another add-on drawn there changes the characters. Read from the last frame the
// renderer drew, which works with the mouse on or off. Unknown counts as covered.
export function covered(renderer, box, rows) {
  const frame = renderer?.currentRenderBuffer
  if (typeof frame?.getRealCharBytes !== "function" || !box) return true
  const lines = new TextDecoder().decode(frame.getRealCharBytes(true)).split("\n")
  for (let i = 0; i < box.height; i++) {
    const shown = (lines[box.y + i] ?? "").slice(box.x).trimEnd()
    if (shown !== (rows[i] ?? "").trimEnd()) return true
  }
  return false
}

// "open" only once all of an unchanged text was read, and a moment has passed.
export function gate(seen, now, stale) {
  if (stale) return "stale"
  if (seen?.doneAt === undefined) return "unread"
  return now - seen.doneAt >= ARM_MS ? "open" : "arming"
}

// `anytime` is for the answer that allows nothing.
export const allows = (action, state) => (action.anytime ? state !== "stale" : state === "open")

// A text that arrives in pages. Until the last one, a line still being received
// is held back, so rows already shown never change.
export function joinPages(pages, more) {
  const text = pages.join("")
  if (!more) return text.replace(/\n$/, "")
  return text.slice(0, Math.max(0, text.lastIndexOf("\n")))
}

export function createDocument(fetch) {
  const pages = []
  let next = 0
  let shown = ""
  let loading
  return {
    text: () => shown,
    more: () => next !== null,
    epoch: () => 0,
    load() {
      if (next === null) return Promise.resolve()
      loading ??= fetch(next).then((reply) => {
        loading = undefined
        if (!reply.ok) return reply.error
        pages.push(reply.text)
        next = reply.next
        shown = joinPages(pages, next !== null)
      })
      return loading
    },
  }
}

// An agent's entries so far; `load` asks for the ones after the last one seen.
// Past `limit` the oldest are dropped, and `epoch` says that rows have moved.
export function createTranscript(ask, runID, agentID, { limit = TRANSCRIPT_SHOWN } = {}) {
  let blocks = []
  let size = 0
  let shown = ""
  let epoch = 0
  let next = 0
  let more = true
  let loading
  const add = (entries) => {
    const added = entries.map((entry) => transcriptText([entry]))
    blocks.push(...added)
    size += added.reduce((sum, block) => sum + block.length + 2, 0)
    next = entries.at(-1).seq + 1
    if (size <= limit) {
      shown = [...(shown ? [shown] : []), ...added].join("\n\n")
      return
    }
    // Down to three quarters, so that it is not done again at once.
    let drop = 0
    while (drop < blocks.length - 1 && size > limit * 0.75) size -= blocks[drop++].length + 2
    blocks = blocks.slice(drop)
    shown = ["(earlier entries are left out)", ...blocks].join("\n\n")
    epoch += 1
  }
  return {
    text: () => shown,
    more: () => more,
    epoch: () => epoch,
    load() {
      loading ??= ask("orch_transcript", { run_id: runID, agent_id: agentID, offset: next }).then((reply) => {
        loading = undefined
        if (!reply.ok) return reply.error
        if (reply.data.entries.length) add(reply.data.entries)
        more = reply.data.next !== null
      })
      return loading
    },
  }
}

// Pages of the result that was opened; another's are never mixed in.
export const diffPages = (ask, runID, head) => createDocument(async (offset) => {
  const reply = await ask("orch_diff", { run_id: runID, offset })
  if (!reply.ok) return reply
  if (reply.data.head !== head) return { ok: false, error: "changed" }
  return { ok: true, text: reply.data.text, next: reply.data.next }
})

export const outputPages = (ask, runID, check) => createDocument(async (offset) => {
  const reply = await ask("orch_output", { run_id: runID, check, offset })
  return reply.ok ? { ok: true, text: reply.data.text, next: reply.data.next } : reply
})

// ---- wording, as the host has it ------------------------------------------------

export const GROUPS = [["needs_you", "Needs you"], ["working", "Working"], ["done", "Done"], ["failed", "Failed"]]
export const STAGE_NAMES = { plan: "Plan", build: "Build in parallel", combine: "Combine", verify: "Verify", apply: "Apply" }
const STAGE_MARKS = { done: " ✓", active: " ●", failed: " ✗", waiting: "" }
export const FINISHED_STATES = ["applied", "discarded", "failed", "stopped", "uncertain"]
export const REASON_TEXT = {
  plan: "The planner did not return a usable plan.",
  model: "The chosen model could not be used.",
  sandbox: "The agent sandbox could not start.",
  server: "An agent's OpenCode server stopped.",
  agent: "An agent did not finish its turn.",
  blocked: "A builder reported that it is blocked and made no changes.",
  "no-changes": "The builders made no changes.",
  conflicts: "The builders' changes could not be combined.",
  checks: "A check failed on the combined changes.",
  artifact: "The results are missing or too large to verify.",
  deadline: "The time limit was reached.",
  interrupted: "The run was interrupted.",
  container: "The workspace container stopped or changed.",
  engine: "The run engine stopped unexpectedly.",
  uncertain: "The outcome could not be confirmed. Check your checkout.",
  budget: "The model spending limit of an agent or of the run was reached.",
  project: "Factory needs the project to be a Git repository with that commit.",
}
export const WARNING_TEXT = {
  uncommitted: "Agents do not see the uncommitted changes in your checkout.",
  prepare: "Installing dependencies failed; packages may be missing.",
  skipped: "A task was skipped because its agent was stopped.",
  tools: "Agents lack some of your tools; their timelines say which.",
  "ssh-answer": "A planner's question was answered in the SSH view; the answer is part of the goal.",
  sockets: "Linux here is older than 7.1: agents and checks cannot listen or " +
    "connect on Unix sockets, so what needs that fails, even if the code is right.",
  web: "Reviewer 2 has no web access: your rules refuse webfetch, or this OpenCode has no " +
    "webfetch tool.",
}
export const BLOCKER_TEXT = {
  checks: "A check failed.",
  review: "A review is missing or unreadable.",
  state: "The run is not ready to apply.",
  checkout: "Your checkout no longer fits: HEAD moved, a merge or rebase is in progress, or you changed the same files.",
}
export const NEEDS_TEXT = {
  flags: "Confirm the flagged files.",
  replaced: "Confirm the replaced checks.",
  findings: "Confirm the reviewers' objections.",
  unprotected: "Warning: this folder's filesystem cannot take the protected apply. The workspace writes the files itself, so your computer cannot ensure that only the changes shown are written.",
}
export const FLAG_WORDS = {
  symlink: "symbolic link",
  submodule: "submodule",
  opencode: "OpenCode setting",
  "git-hook": "Git hook",
  ci: "CI workflow",
  tooling: "developer tooling",
  build: "build file",
  script: "script",
  executable: "executable",
  "ignore-rules": "changes ignore rules",
  "not-shown": "not shown in the diff",
  ignored: "hidden by your ignore rules",
  "required-check": "protected by your required check",
}
export const DECISIONS = {
  pending: "pending",
  approve: "approves",
  "changes-requested": "requests changes",
  invalid: "unreadable review",
}
export const DETAILS_LOST_TEXT = "Review and check details, and any fix instructions, were not kept after a restart, and " +
  "nothing can be fixed, moved or verified again; read the diff."
export const FROM_REPORT_TEXT = "Review notes, findings, check output and fix instructions are from this run's report, " +
  "saved before Factory restarted. Agents' final replies were not kept, and nothing can be " +
  "fixed, moved or verified again."
export const ATTEMPTS = 3 // of a builder's or the resolver's task
export const RETRY_WARNING = "It starts over in a fresh copy. What the last attempt did outside its copy, " +
  "such as posts through tools or installed packages, is not undone."
export const DROPPED_TEXT = "Dropped tasks, not in these changes"
export const RETRY_SHORT = "Posts and installs are not undone" // a dialog cuts a longer line
export const ROUNDS = 2
export const FIX_SHORT = "150 requests, 4M tokens; posts are not undone"
export const VERIFY_SHORT = "150 requests, 4M tokens of its own"
export const NETWORK_WARNING = "The agent can send data to this site."
// What an agent asks for and what approving it does, by the request's action.
export const REQUEST_WORDS = {
  python: "asks for Python packages",
  npm: "asks for npm packages",
  system: "asks for system packages",
  service: "asks to reach a local service",
}
const PACKAGE_WARNING = "It also goes into the check copies and into agents started later."
export const REQUEST_WARNINGS = {
  python: PACKAGE_WARNING,
  npm: PACKAGE_WARNING,
  system: "Root installs it and runs its scripts in your workspace container, " +
    "where it stays until 'oc-box reset'.",
  service: "Opens it to the whole run. A service that runs commands lets agents " +
    "leave their sandbox.",
}
export const SYSTEM_INSTALLS_TEXT = "The supervisor may install system packages."
export const KEPT_SUFFIX = "; changes kept" // ends the summary of a run keeping failed work
export const KEPT_TEXT = "They cannot be applied. Discard them when you are done."
export const UNVERIFIED_TEXT = "They cannot be applied until they are verified."
export const NOT_TESTED_TEXT = "Not tested: no check ran on these changes."
export const SAID_TEXT = "Comments, answers and messages the agents took as yours"
export const ASKED_TEXT = "Instructions given to the fixer and reviewers"
export const UNUSED_TEXT = "Asked of a fix round that was not adopted, so not in these changes"
export const REPLIES_TEXT = "Final replies of the agents: their own claims, not checked"
export const REVIEWER2_TEXT = "Its provider receives the changes and the project files it reads."
export const REVIEWER_WEB_TEXT = "Reviewer 2 can fetch web pages where OpenCode has a webfetch tool. " +
  "A page can mislead it, and it can send out what it reads."
export const REPORTS_KEPT_TEXT = "Saved run reports are kept."
export const PLAN_WAITS_TEXT = "Your approval" // the plan stage's detail while nothing else is said
export const REQUIRED_TEXT = "yours" // marks a check the user requires of every run
export const REQUIRED_FAILS_TEXT = "The result can only be applied if the agents make your check pass, so the " +
  "run waits for your approval."
export const CHECK_DROPPED_TEXT = "Removed by a revision"
export const COMMENT_FORMAT = "path:12: text, path:old:12: text (a removed line) or path: text"
// How a plan's check did when it was tried before the plan was offered.
export const BASELINE_TEXT = {
  passed: "passes on the unchanged code",
  failed: "fails on the unchanged code",
}
// A plan's list of the MCP servers builders get (``setup``).
export const SERVERS_TITLE = "MCP servers for builders"
export const SERVERS_WARNING = "Tools your permission rules allow run without asking, " +
  "also ones that post or delete."
export const NO_SERVERS_TEXT = "None."
export const RELAYED_TEXT = "remote, through Factory's relay"
export const PROJECT_REMOTE_TEXT = "remote, from the project's config"
export const PROJECT_LOCAL_TEXT = ", from the project's config"
export const LEFT_OUT_TITLE = "Not given to agents (a change needs a new run)"
// For a check the planner changed or tried to drop after seeing it fail there.
export const CHECK_REPLACED_TEXT = "The planner replaced"
export const CHECK_RESTORED_TEXT = "The planner tried to drop this check, so it stays."
// For a result's replaced check whose commands a restart lost.
export const CHECK_LOST_TEXT = "The planner replaced a check; its commands were not kept."
// A request that cannot be shown whole says so in its message.
export const HIDDEN_NOTICE = "Not all of this request can be shown, so it can only be denied."
export const HIDDEN_PATTERNS_NOTICE =
  "Not all that 'run' would allow can be shown; answer 'once' or 'deny'."
export const LONG_NOTICE = "A long request is only allowed once; answer 'once' or 'deny'."
export const SANDBOX_TEXT = {
  platform: "The agent sandbox needs Linux on x86_64 or arm64.",
  kernel: "The agent sandbox needs Linux 6.12 or later.",
  landlock: "The agent sandbox needs Landlock ABI 6 or later to be enabled.",
  userns: "The agent sandbox needs unprivileged user namespaces in this container.",
  mounts: "The agent sandbox could not set up its private mounts.",
  network: "The agent sandbox could not set up its private network.",
  seccomp: "The agent sandbox could not install its system call filter.",
  layout: "The agent folder overlaps the project or another protected folder.",
  setup: "The agent sandbox could not be set up.",
}
const PERMISSIONS = { ask: "ask before commands", auto: "auto" }
const word = (table, key) => table[key] ?? name(key)
const capital = (text) => text.charAt(0).toUpperCase() + text.slice(1)
export const counted = (count, noun) => `${count} ${noun}${count === 1 ? "" : "s"}`
// The agents the coordinator offers ``action`` for; an older one offers nothing.
export function offeredFor(run, action) {
  const offered = (run.offers ?? []).filter((offer) => offer.action === action)
  return run.agents.filter((agent) => offered.some((offer) => offer.agent_id === agent.id))
}
export const failureText = (agent) => (`Failed (attempt ${agent.attempt} of ${ATTEMPTS}): ` +
  `${one(agent.failure.text)} ${one(agent.failure.no_retry)}`).trim()
// A title is not saved: a run that has none but its ID was read back after a
// restart, which keeps no transcripts.
export const restored = (run) => run.title === run.id
export const agentWord = (agent) => (agent.group === "needs_you" ? "needs you" : name(agent.state))

export function commandText(argv) {
  return argv.map((arg, index) => {
    const text = name(arg)
    if (/^[A-Za-z0-9_@%+=:,./-]+$/.test(text) && (index || !text.includes("="))) return text
    if (!text.includes("'")) return `'${text}'`
    return `"${text.replace(/(["$`]|\\(?=[\\"$`]|$))/g, "\\$1")}"`
  }).join(" ")
}

export const runTitle = (run) => one(run.title) || name(run.id)
export const checkName = (check) => name(check.name) + (check.required ? ` (${REQUIRED_TEXT})` : "")

// The runs in the list's order, each with the group heading it starts.
export function runRows(snapshot) {
  return GROUPS.flatMap(([group, heading]) => snapshot.runs.filter((run) => run.group === group)
    .map((run, index) => ({
      id: run.id,
      heading: index ? "" : heading,
      title: runTitle(run),
      detail: [run.paused && "paused", one(run.summary), run.recoverable && "recovery needed"]
        .filter(Boolean).join(" · "),
    })))
}

export function stateText(run) {
  let text
  if (run.recoverable) text = "An apply to your checkout did not finish cleanly. Recover it from the project folder on your computer:"
  else if (run.state === "awaiting_plan") {
    text = "Read the plan (p), then approve it or ask for changes there. Agents have not started."
  }
  else if (run.state === "ready" && !run.result) text = "The saved results are still loading."
  else if (run.state === "ready") {
    text = "Ready to review. Your checkout is unchanged until you apply."
    if (!run.result.checks.length) text = `${NOT_TESTED_TEXT} ${text}` // at the top of the screen
  }
  else if (run.state === "applying") text = "Applying to your checkout. Wait for the outcome."
  else if (run.state === "applied") text = "Applied to your checkout as uncommitted changes."
  else if (run.state === "discarded") text = "Discarded."
  else if (keepsWork(run)) text = `${one(run.summary)}. ${run.reason === "checks" ? KEPT_TEXT : UNVERIFIED_TEXT}`
  // The summary names whose limit it was, or the failed checks.
  else if (run.reason === "budget" || run.reason === "checks") text = one(run.summary)
  else if (FINISHED_STATES.includes(run.state)) text = REASON_TEXT[run.reason] ?? `${capital(name(run.state))}.`
  else text = "Your checkout is unchanged until you apply."
  return run.paused ? `${text} Paused: nothing new starts; running turns finish.` : text
}

export const running = (run) => Boolean(run.round) && run.round.outcome === null

export function stageDetail(run) {
  const stage = run.stages.find((item) => item.state === "active" || item.state === "failed") ?? run.stages.at(-1)
  let counts = stage?.state === "active" && (stage.id === "plan" || stage.id === "build")
  // A revision that could not be made says why only here.
  if (stage?.id === "plan" && run.state === "awaiting_plan") counts = stage.detail === PLAN_WAITS_TEXT
  // A held builder is said, and what a running round is at.
  if (!stage?.detail || (counts && !run.offers?.length && !running(run))) return ""
  return `${word(STAGE_NAMES, stage.id)}: ${one(stage.detail)}`
}

// What an agent asked for with its request tool: a package or a service.
export const asked = (request) => request.kind === "package" || request.kind === "service"

const asks = (run, request) => {
  const agent = run.agents.find((item) => item.id === request.agent_id)
  const label = agent ? name(agent.name) : name(request.agent_id)
  const who = agent?.role === "builder" ? `${label} agent` : label
  if (request.kind === "network") return [`${who} asks to reach`, exact(request.host)]
  if (request.kind === "question") return [`${who} asks`, words(request.message)]
  const action = name(request.action)
  if (asked(request)) {
    return [`${who} ${word(REQUEST_WORDS, action)}`, request.resources.map(exact).join("\n")]
  }
  const verb = action === "bash" || action === "shell" ? "run" : `use ${action || "a tool"} on`
  return [`${who} asks to ${verb}`, request.resources.map(exact).join("\n")]
}

// One block for each, numbered when there is more than one: a resource of
// several lines cannot pass for several, nor the other way round.
const blocks = (items) => items.flatMap((item, index) => [
  ...(items.length > 1 ? [`${index + 1} of ${items.length}:`] : []),
  quote(exact(item)),
])

// One line about what is asked, with line ends and further resources marked.
// Only the question itself shows a long command whole, and only it can allow it.
const preview = (text) => {
  const line = Array.from(exact(text).replaceAll("\n", " \u23ce "))
  return line.length > 200 ? `${line.slice(0, 200).join("")}\u2026` : line.join("")
}
const wantedShort = (request, wanted) => {
  if (request.kind === "network") return wanted
  if (request.kind === "question") return one(request.message)
  const more = request.resources.length - 1
  return `${preview(request.resources[0] ?? "")}${more > 0 ? ` (and ${more} more)` : ""}`
}

// What stands in the way of applying, as `[severe, text]`.
export function blockerNotes(run) {
  const notes = run.result.apply.blockers.map((blocker) => {
    if (blocker !== "checkout") return [true, `Blocked: ${word(BLOCKER_TEXT, blocker)}`]
    if (run.recoverable) return [false, "Recover the unfinished apply before applying."]
    return [false, `The last apply was refused. ${BLOCKER_TEXT.checkout} Fix that and apply again.`]
  })
  return [...notes, ...run.result.apply.needs.map((need) => [false, word(NEEDS_TEXT, need)])]
}

// The run screen: short rows with a tone, the most urgent first.
export function runLines(run) {
  const lines = []
  const add = (text, tone = "base") => lines.push({ text, tone })
  add(run.stages.map((stage) => word(STAGE_NAMES, stage.id) + (STAGE_MARKS[stage.state] ?? "")).join(" → "), "muted")
  add(stateText(run), run.recoverable ? "warn" : "base")
  if (run.recoverable) add(`  oc-box factory recover ${name(run.id)}`, "warn")
  if (run.round) add(one(run.round.text), "warn")
  const detail = stageDetail(run)
  if (detail) add(detail, "muted")
  if (run.usage) add(`Used: ${one(run.usage.text)}`, "muted")
  for (const warning of run.warnings) add(`! ${word(WARNING_TEXT, warning)}`, "warn")
  if (run.requests.length) {
    add("")
    add("Waiting for you (w reads and answers)", "warn")
    for (const request of run.requests) {
      const [heading, wanted] = asks(run, request)
      add(`  ${heading}: ${wantedShort(request, wanted)}`, "warn")
    }
  }
  if (run.agents.length) {
    add("")
    add("Agents", "muted")
    const column = Math.min(20, Math.max(...run.agents.map((agent) => name(agent.name).length)))
    for (const agent of run.agents) {
      add(`${name(agent.name).padEnd(column)}  ${agentWord(agent).padEnd(10)} ${one(agent.latest)}`,
        agent.group === "needs_you" ? "warn" : agent.state === "failed" ? "error" : "base")
      if (agent.usage) add(`  ${one(agent.usage.text)}`, "muted")
      if (agent.failure) add(`  ${failureText(agent)}`, "warn")
      if (offeredFor(run, "retry").includes(agent)) add(`  Retry: ${RETRY_WARNING}`, "muted")
    }
  }
  const result = run.result
  if (result) {
    add("")
    add(`Changes · ${counted(result.files_total, "file")} · ${result.flags_total} flagged · ` +
      (result.checks.map((check) => `${checkName(check)} ${name(check.state)}`).join(", ") || "no checks"))
    for (const review of result.reviews) add(`Reviewer ${name(review.agent_id).slice(1)}: ${word(DECISIONS, review.decision)}`)
    if (earlierLines(result).length) add("Earlier objections still need acknowledging (r reads them)", "warn")
    if (run.state === "ready") {
      for (const [severe, text] of blockerNotes(run)) add(text, severe ? "error" : "warn")
    }
  }
  add("")
  if (run.system_installs) add(SYSTEM_INSTALLS_TEXT, "warn")
  if (run.models?.reviewer2) add(`Second reviewer: ${name(run.models.reviewer2)}. ${REVIEWER2_TEXT}`, "muted")
  if (run.reviewer_web) add(REVIEWER_WEB_TEXT, "warn")
  add(`Permissions: ${word(PERMISSIONS, run.permissions)} · up to ${counted(run.max_agents, "agent")}` +
    (run.truncated ? " · some details are left out" : ""), "muted")
  return lines
}

// [title, lines, warning] of each list of a plan's ``setup``.
export function setupSections(setup) {
  const servers = setup.servers.map((server) => {
    if (server.type === "remote") {
      return `${server.name}: ${server.project ? PROJECT_REMOTE_TEXT : RELAYED_TEXT}`
    }
    const names = server.variables.join(", ")
    const given = names ? `environment variables ${names}` : "no environment variables"
    const from = server.project ? PROJECT_LOCAL_TEXT : ""
    return `${server.name}: runs ${server.program} with ${given}${from}`
  })
  const sections = [
    [SERVERS_TITLE, servers.length ? servers : [NO_SERVERS_TEXT], servers.length ? SERVERS_WARNING : ""],
  ]
  if (setup.left_out.length) sections.push([LEFT_OUT_TITLE, [...setup.left_out], ""])
  if (setup.more) sections.at(-1)[1].push(`${setup.more} more not shown.`)
  return sections
}

export function planText(plan, systemInstalls = false) {
  const lines = [`Plan · revision ${plan.revision}`]
  if (plan.summary) lines.push(quote(plan.summary))
  plan.tasks.forEach((task, index) => {
    lines.push("", `${index + 1}. ${one(task.name)}`, quote(task.goal))
    if (task.paths.length) lines.push(`  Paths: ${task.paths.map(name).join(", ")}`)
  })
  lines.push("", "Checks, run offline on the combined changes")
  lines.push(...plan.checks.flatMap((check) => {
    const tried = BASELINE_TEXT[check.baseline]
    return [
      `  ${checkName(check)}${tried ? ` (${tried})` : ""}: ${commandText(check.argv)}`,
      ...(check.required && check.baseline === "failed" ? [`    ${REQUIRED_FAILS_TEXT}`] : []),
      ...(check.replaced ? [`    ${CHECK_REPLACED_TEXT}: ${commandText(check.replaced)}`] : []),
      ...(check.restored ? [`    ${CHECK_RESTORED_TEXT}`] : []),
    ]
  }))
  if (!plan.checks.length) lines.push("  None: the result will not be tested.")
  for (const check of plan.dropped ?? []) {
    lines.push(`  ${CHECK_DROPPED_TEXT}: ${name(check.name)}: ${commandText(check.argv)}`)
  }
  if (plan.prepare.length) {
    lines.push("", "Prepare, reaching package registries only")
    lines.push(...plan.prepare.map((argv) => `  ${commandText(argv)}`))
  }
  for (const [title, items, warning] of plan.setup ? setupSections(plan.setup) : []) {
    lines.push("", title, ...items.map((item) => `  ${name(item)}`))
    if (warning) lines.push(`  ${warning}`)
  }
  if (systemInstalls) lines.push("", SYSTEM_INSTALLS_TEXT)
  return lines.join("\n")
}

// What a result says under a check the planner replaced.
const replacedLines = (check) => {
  if (!check.replaced) return []
  if (!check.replaced.length) return [`    ${CHECK_LOST_TEXT}`]
  return [
    ...(check.argv.length ? [`    Runs: ${commandText(check.argv)}`] : []),
    `    ${CHECK_REPLACED_TEXT}: ${commandText(check.replaced)}`,
  ]
}

// What became of a result's conflicts. The changed files are listed only once
// every conflict was resolved.
export const conflictOutcome = (run) => {
  if (run.result.files_total) return "resolved"
  return run.state === "combining" ? "being resolved" : "not resolved"
}

function reviewLines(review) {
  const lines = [`  Reviewer ${name(review.agent_id).slice(1)}: ${word(DECISIONS, review.decision)}`]
  if (review.notes) lines.push(quote(review.notes))
  for (const finding of review.findings) {
    lines.push(`    ${name(finding.path)}${finding.line ? `:${finding.line}` : ""}`, quote(finding.text))
  }
  return lines
}

// The objections reviewers had to results that fix rounds replaced or did not adopt.
export const movedText = (old, now) => `Moved from commit ${old.slice(0, 12)} to ${now.slice(0, 12)}.`

export function earlierLines(result) {
  return (result.earlier ?? []).flatMap((entry) => entry.reviews
    .filter((review) => review.decision === "changes-requested")
    .flatMap((review) => [
      `  On ${entry.round ? "an earlier result" : "the first result"}:`,
      ...reviewLines(review),
    ]))
}

export function resultText(run) {
  const result = run.result
  const lines = run.round ? [one(run.round.text), ""] : []
  lines.push(`Changes · ${counted(result.files_total, "file")}`)
  if (result.moved_from) lines.push(movedText(result.moved_from, run.base))
  if (run.warnings.includes("ssh-answer")) lines.push(WARNING_TEXT["ssh-answer"])
  for (const file of result.files) {
    const delta = file.added === null || file.removed === null ? "binary" : `+${file.added} -${file.removed}`
    lines.push(`  ${name(file.status)} ${name(file.path)}  ${delta}`)
  }
  if (result.files_total > result.files.length) lines.push(`  … ${result.files_total - result.files.length} more`)
  if (result.flags.length) {
    lines.push("", "Flagged files · read these before applying")
    lines.push(...result.flags.map((flag) => `  ! ${name(flag.path)} · ${word(FLAG_WORDS, flag.category)}`))
    if (result.flags_total > result.flags.length) lines.push(`  … ${result.flags_total - result.flags.length} more`)
  }
  if (result.conflicts.length) {
    lines.push("", `Conflicts, ${conflictOutcome(run)}`, ...result.conflicts.map((path) => `  ${name(path)}`))
  }
  if (result.dropped?.length) {
    lines.push("", DROPPED_TEXT, ...result.dropped.map((task) => `  ${name(task.id)} ${name(task.name)}`))
  }
  lines.push("", "Checks")
  if (result.details_lost) lines.push(`  ${DETAILS_LOST_TEXT}`)
  if (result.from_report) lines.push(`  ${FROM_REPORT_TEXT}`)
  if (!result.checks.length) lines.push(`  ${NOT_TESTED_TEXT}`)
  for (const check of result.checks) {
    lines.push(`  ${checkName(check)}: ${name(check.state)}` +
      (check.baseline === "not-run" ? "" : ` · on the base commit: ${name(check.baseline)}`))
    lines.push(...replacedLines(check))
  }
  lines.push("", "Reviews")
  for (const review of result.reviews) lines.push(...reviewLines(review))
  if (result.said?.length) lines.push("", SAID_TEXT, ...result.said.map(quote))
  if (result.asked?.length) lines.push("", ASKED_TEXT, ...result.asked.map(quote))
  const unused = [
    result.unused_message,
    ...(result.unused_comments ?? []).map((comment) => commentLine({ ...comment, path: name(comment.path) })),
    ...(result.unused_findings ?? []).map((pick) => `Finding ${name(pickKey(pick))}`),
  ].filter(Boolean)
  if (unused.length) lines.push("", UNUSED_TEXT, ...unused.map(quote))
  if (result.round_files?.length) {
    lines.push("", "Changed by the fix rounds' last result", ...result.round_files.map((path) => `  ${name(path)}`))
    if (result.round_files_total > result.round_files.length) {
      lines.push(`  … ${result.round_files_total - result.round_files.length} more`)
    }
  }
  const objected = earlierLines(result)
  if (objected.length) lines.push("", "Earlier objections · they still need acknowledging", ...objected)
  if (result.replies?.length) {
    lines.push("", REPLIES_TEXT)
    for (const reply of result.replies) lines.push(`  ${name(reply.agent_id)} ${one(reply.name)}`, quote(reply.text))
  }
  if (run.state === "ready") lines.push("", ...blockerNotes(run).map(([, text]) => text))
  return lines.join("\n")
}

// The answers a request can take, as factory_orch_protocol.request_answers.
export function answersFor(request) {
  if (asked(request) || request.kind === "question") return ["once", "deny"]
  const message = request.kind === "permission" ? request.message : ""
  if (message === HIDDEN_NOTICE) return ["deny"]
  return [HIDDEN_PATTERNS_NOTICE, LONG_NOTICE].includes(message) ? ["once", "deny"] : ["once", "run", "deny"]
}

export function questionTitle(run, request) {
  const [heading, wanted] = asks(run, request)
  return `${heading}: ${wantedShort(request, wanted)}`
}

export function questionText(run, request) {
  const [heading, wanted] = asks(run, request)
  if (request.kind === "question") {
    return [`${heading}:`, quote(request.message), "Answer it with text, or skip it."].join("\n")
  }
  const allowed = answersFor(request)
  const limited = !asked(request) && allowed.length < 3
  const network = request.kind === "network"
  const lines = limited ? [`! ${one(request.message)}`] : []
  lines.push(`${heading}:`, ...(network ? [quote(wanted)] : blocks(request.resources)))
  if (asked(request)) {
    lines.push("Reason:", quote(request.message), word(REQUEST_WARNINGS, request.action))
  } else if (request.message && !limited && !(network && request.message === NETWORK_WARNING)) {
    lines.push("Sent with the request:", quote(request.message))
  }
  if (!request.held) lines.push("It was refused for now. Allowing lets it retry.")
  if (network) {
    lines.push(NETWORK_WARNING, "Once: this agent until it finishes. For this run: every builder.")
  } else if (allowed.includes("run")) {
    lines.push("For this run would also allow:",
      ...blocks(request.patterns.length ? request.patterns : request.resources))
  }
  return lines.join("\n")
}

export function startText(inputs) {
  return [
    "Goal:",
    quote(inputs.goal),
    `Planner: ${name(inputs.planner_model)}`,
    `Builders: ${name(inputs.builder_model)}`,
    `Reviewers: ${name(inputs.reviewer_model)}`,
    ...(inputs.reviewer2_model ? [`Second reviewer: ${name(inputs.reviewer2_model)}. ${REVIEWER2_TEXT}`] : []),
    ...(inputs.reviewer_web ? [REVIEWER_WEB_TEXT] : []),
    ...(inputs.ask_first ? ["The planner may ask you questions before its plan."] : []),
    `Up to ${counted(inputs.max_agents, "agent")} · permissions: ${word(PERMISSIONS, inputs.permissions)} · ` +
      (inputs.approval === "start"
        ? "agents start without asking you to approve the plan"
        : "you approve the plan first"),
    "Agents work on copies of your committed files. The goal and code go to these providers.",
  ].join("\n")
}

export function clearText(runs) {
  return [
    ...runs.map((run) =>
      `  ${runTitle(run)} · ${name(run.state)}${keepsWork(run) ? " · its kept changes go too" : ""}`),
    "They are removed from the list for good, with old Factory program folders nothing uses. " +
      `Your checkout is not changed. ${REPORTS_KEPT_TEXT}`,
  ].join("\n")
}

// ---- the start options and the fix form ----------------------------------------

// Beyond the roles' models: each is sent only where it changes something.
export const startOptions = (reviewer, { reviewer2, web, askFirst }) => ({
  ...(reviewer2 && reviewer2 !== reviewer ? { reviewer2_model: reviewer2 } : {}),
  ...(web ? { reviewer_web: true } : {}),
  ...(askFirst ? { ask_first: true } : {}),
})

export const runOptions = ({ reviewer2, web, askFirst }) => [
  { title: "Continue", value: "" },
  { title: `Second reviewer model: ${reviewer2 ? name(reviewer2) : "same as the first"}`, value: "reviewer2" },
  { title: `Reviewer web access: ${web ? "on" : "off"}`, value: "web" },
  { title: `Ask me questions first: ${askFirst ? "on" : "off"}`, value: "askFirst" },
]

const LINE_COMMENT = /^(.+?):(old:)?([1-9][0-9]{0,8}): (.*\S.*)$/u
const FILE_COMMENT = /^([^:]+): (.*\S.*)$/u

// As factory_orch_protocol.parse_comments: `[comments, ""]` or `[null, problem]`.
export function parseComments(text) {
  const comments = []
  for (const line of text.split("\n").filter((item) => item.trim())) {
    const at = LINE_COMMENT.exec(line)
    const file = !at && FILE_COMMENT.exec(line)
    if (at) comments.push({ path: at[1], side: at[2] ? "old" : "new", line: Number(at[3]), text: at[4].trim() })
    else if (file) comments.push({ path: file[1], side: "new", line: null, text: file[2].trim() })
    else return [null, `Write each comment as ${COMMENT_FORMAT}.`]
  }
  const fits = comments.length > 0 && comments.length <= COMMENTS && comments.every((comment) =>
    !textProblem(comment.path, PATH_BYTES) && !textProblem(comment.text, COMMENT_BYTES))
  if (fits) return [comments, ""]
  return [null, `Give 1 to ${COMMENTS} comments, each of at most ${COMMENT_BYTES} bytes ` +
    `on a path of at most ${PATH_BYTES}.`]
}

export const commentLine = ({ path, side, line, text }) =>
  `${path}${line === null ? "" : `:${side === "old" ? "old:" : ""}${line}`}: ${text}`

export const pickKey = (pick) => `${pick.agent_id}:${pick.number}`

// The reviewers' findings as the coordinator numbers them: from 1 in each review.
export const numberedFindings = (result) => result.reviews.flatMap((review) =>
  review.findings.map((finding, index) => ({ pick: { agent_id: review.agent_id, number: index + 1 }, finding })))

export const findingOptions = (result, picked) => [
  { title: picked.size ? `Continue with ${counted(picked.size, "finding")}` : "Continue without picking", value: "" },
  ...numberedFindings(result).map(({ pick, finding }) => ({
    title: `${picked.has(pickKey(pick)) ? "[x]" : "[ ]"} ${name(pickKey(pick))} ` +
      `${name(finding.path)}${finding.line ? `:${finding.line}` : ""}`,
    value: pickKey(pick),
    description: one(finding.text),
  })),
]

// An entry's value is its place in the list; adding is the place after the last.
export const commentOptions = (comments) => [
  { title: comments.length ? `Continue with ${counted(comments.length, "comment")}` : "Continue without comments",
    value: -1 },
  { title: "Add a comment", value: comments.length, description: "On a line or a file of the diff" },
  ...comments.map((comment, index) =>
    ({ title: name(commentLine(comment)), value: index, description: "Edit or remove" })),
]

// What the last fix round was asked and was not adopted, or `undefined`.
export function unusedRequest(result) {
  const message = result.unused_message ?? ""
  const comments = result.unused_comments ?? []
  const findings = result.unused_findings ?? []
  return message || comments.length || findings.length ? { message, comments, findings } : undefined
}

export const requestSummary = ({ message, comments, findings }) => [
  comments.length && counted(comments.length, "comment"),
  findings.length && `findings ${name(findings.map(pickKey).join(", "))}`,
  one(message),
].filter(Boolean).join(" · ")

// ---- what is offered, as the coordinator decides it -----------------------------

export const ACTIVE_STATES = ["planning", "awaiting_plan", "preparing", "building", "combining", "verifying", "applying"]
export const stoppable = (run) =>
  !FINISHED_STATES.includes(run.state) && run.state !== "ready" && run.state !== "applying"
// The agents that can still be messaged or stopped.
export const builders = (run) => (ACTIVE_STATES.includes(run.state)
  ? run.agents.filter((agent) => agent.role === "builder" &&
    !["done", "failed", "stopped", "finishing"].includes(agent.state))
  : [])
// Those that can be stopped, and the failed ones whose task can be dropped.
export const stoppableAgents = (run) => [...builders(run), ...offeredFor(run, "drop")]
export const retryAgent = (ask, run, agent, message, generation) => write(ask, "orch_retry_agent",
  { run_id: run.id, agent_id: agent.id, attempt: agent.attempt + 1, message }, generation)
export const offeredRound = (run, kind) => (run.offers ?? []).some((offer) => offer.action === kind)
export const fixable = (run) => offeredRound(run, "fix")
export const needsMessage = (run) =>
  (run.offers ?? []).some((offer) => offer.action === "fix" && offer.needs_message === true)
export const roundNumber = (run) => run.round?.number ?? 0
export const fixRounds = (run) => run.round?.fixes ?? 0
const roundRequest = (run) => ({ run_id: run.id, head: run.result.head, round: roundNumber(run) + 1 })
export const fixRun = (ask, run, { message, comments = [], findings = [] }, generation) =>
  write(ask, "orch_fix", {
    ...roundRequest(run), message, ...(comments.length ? { comments } : {}), ...(findings.length ? { findings } : {}),
  }, generation)
// A move or a verification, as ``kind`` says.
export const startRound = (ask, kind, run, generation) =>
  write(ask, { move: "orch_move", verify: "orch_verify" }[kind], roundRequest(run), generation)
export const approvable = (run) => run.state === "awaiting_plan" && Boolean(run.plan)
export const appliable = (run) =>
  run.state === "ready" && Boolean(run.result?.apply.allowed) && !run.recoverable
// A failed run whose work stays until discarded, as the host's keeps_work.
export const keepsWork = (run) => run.state === "failed" && Boolean(run.summary?.endsWith(KEPT_SUFFIX))
// A finished run that keeps no results is only removed: discarding would do less.
export const discardable = (run) =>
  ["ready", "failed", "stopped", "uncertain"].includes(run.state) && !run.recoverable &&
    !(removable(run) && !run.result && !keepsWork(run))
export const removable = (run) =>
  ["applied", "discarded", "failed", "stopped"].includes(run.state) && !run.recoverable

// Every list starts on the entry that changes nothing, or changes the least.
export const confirmOptions = (keep, act, description) =>
  [{ title: keep, value: "keep" }, { title: act, value: "act", description }]

export const stopOptions = (run) => [
  { title: "Nothing, keep it running", value: "keep" },
  { title: "The whole run", value: "run", description: "Ends its agents and removes its results" },
  ...builders(run).map((agent) => ({
    title: `Only the ${name(agent.name)} agent`, value: `agent:${agent.id}`, description: "Its task is skipped",
  })),
  ...offeredFor(run, "drop").map((agent) => ({
    title: `Drop the ${name(agent.name)} task`, value: `agent:${agent.id}`,
    description: "It failed; the run goes on without it",
  })),
]

export const APPROVAL_OPTIONS = [
  { title: "Approve the plan first", value: "ask" },
  { title: "Start right away", value: "start", description: "Agents start without showing you the plan" },
]
export const PERMISSION_OPTIONS = [
  { title: "Ask before commands", value: "ask", description: "Also before configuration edits" },
  { title: "Auto", value: "auto", description: "Commands and tools run without asking" },
]
export const AGENT_OPTIONS = [1, 2, 3, 4].map((count) => ({ title: String(count), value: count }))

export const notesText = (notes) => notes.map((note) =>
  `${name(note.from)} → ${name(note.to)} · ${name(note.kind)} · ${name(note.delivery)}\n${quote(note.text)}`)
  .join("\n\n") || "No notes yet."

export function transcriptText(entries) {
  return entries.map((entry) => `${name(entry.kind)}\n${quote(entry.text)}`).join("\n\n")
}

export function headerText(snapshot) {
  const need = snapshot.attention === 1 ? "needs" : "need"
  return `${snapshot.attention} ${need} you · ${snapshot.slots.used}/${snapshot.slots.total} agent slots`
}

export const unavailableText = (snapshot) =>
  snapshot.unavailable === null ? "" : SANDBOX_TEXT[snapshot.unavailable] ?? SANDBOX_TEXT.setup

// The list's models, each with its usable variants; a long list leaves them out.
export function modelList(models) {
  return models.filter((item) => !item.model.includes("#")).map((item) => ({
    model: name(item.model),
    id: item.model,
    label: one(item.label),
    supported: item.supported,
    variants: variantsOf(models, item.model),
  }))
}

export const variantsOf = (models, model) => models
  .filter((item) => item.supported !== false && item.model.startsWith(`${model}#`))
  .map((item) => item.model.slice(model.length + 1))

export const checksWithOutput = (run) => (run.result && !run.result.details_lost
  ? run.result.checks.filter((check) => ["passed", "failed", "timeout"].includes(check.state))
    .sort((a, b) => (a.state === "passed") - (b.state === "passed"))
  : [])

// What a text read earlier was built from, of an `orch_run` reply: once it
// differs, the text is old and nothing may be answered from it.
export const binding = {
  // A plan that waits is bound to its coordinator too: the approval names both.
  plan: ({ run, generation }) =>
    JSON.stringify([run.plan?.revision, run.state === "awaiting_plan" && generation]),
  // A round that is not adopted keeps the head but adds to what is read.
  result: ({ run }) => `${run.result?.head} ${roundNumber(run)}`,
  diff: ({ run }) => String(run.result?.head),
  output: ({ run }) => String(run.result?.head),
  notes: ({ run }) => String(run.notes.at(-1)?.seq ?? 0),
  question: ({ run, generation }, id) => {
    const request = run.requests.find((item) => item.id === id)
    return request ? JSON.stringify([generation, { ...request, created_at: 0 }]) : ""
  },
}

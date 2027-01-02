/** @jsxImportSource @opentui/solid */
// The Factory screens inside OpenCode. What they show, what may be done and how
// it was read is in factory_tui_rules.mjs. Applying is confirmed on the host's
// own screen; recovering is a command on the host, which the run's screen names.
import { createEffect, createMemo, createSignal, ErrorBoundary, For, onCleanup, Show } from "solid-js"
import {
  AGENT_OPTIONS, agentWord, allows, ANSWER_BYTES, answers, answersFor, appliable, applyRun,
  APPROVAL_OPTIONS, approvable, asked, ARM_MS, binding, builders, capable, checkName, checksWithOutput, clampTop,
  clearText, COMMENT_FORMAT, commentLine, commentOptions, COMMENTS, confirmationGone, confirmOptions, counted, covered,
  createChannel, createDocument, createTranscript, createWrapper, diffPages, discardable, ensureFactory,
  errorText, failureText, gate, GOAL_BYTES, headerText, keepsWork, MESSAGE_BYTES, modelList, normalize, notesText,
  offeredFor, outputPages, RETRY_SHORT, retryAgent, stoppableAgents, fixable, fixRun, FIX_SHORT, roundNumber, ROUNDS,
  fixRounds, needsMessage, offeredRound, running, startRound, VERIFY_SHORT,
  PERMISSION_OPTIONS, planText, questionText, questionTitle, rearm, refusedText, removable, restored, resultText,
  runLines, runRows, runTitle, startRun, startText, stoppable, stopOptions, textProblem, track,
  unavailableText, variantsOf, visible, watchAlerts, wrapRows, write,
  findingOptions, numberedFindings, parseComments, PICKED, pickKey, REPORTS_KEPT_TEXT, requestSummary, runOptions,
  startOptions, unusedRequest,
} from "./factory_tui_rules.mjs"

const ROUTE = "oc-box.factory"
const POLL_MS = 1000
const TICK_MS = 50
const NOTE_MS = 6000
// Everything this screen reads of a run; an older coordinator's client leaves out what it lacks.
const readRun = (app, runID) => app.ask("orch_run", { run_id: runID, extras: true, rounds: true, replies: true, said: true, messages: true })

// Resolves to `undefined` where the plugin API cannot carry these screens.
export function install(context, { name }) {
  if (!capable(context)) return
  const ask = createChannel(name)
  const [view, setView] = createSignal({ name: "runs" })
  const [selected, setSelected] = createSignal()
  const [note, setNote] = createSignal()
  const [busy, setBusy] = createSignal(false)
  // What the host drew over the screens, unseen from here; "" for nothing.
  const [away, setAway] = createSignal("")
  let back = { type: "home" }
  const app = {
    context, ask, view, selected, setSelected, note, busy, setBusy, away, setAway,
    draft: { goal: "", models: {} }, // kept while the screens are installed
    go: (next) => { setNote(); setView(next) },
    say: (text, tone = "base") => {
      const said = text ? { text, tone } : undefined
      setNote(said)
      // Good news is not left standing while the run moves on; a problem is.
      if (tone === "good") setTimeout(() => { if (note() === said) setNote() }, NOTE_MS).unref?.()
    },
    leave: () => context.ui.router.navigate(back),
  }
  const unregister = context.ui.router.register({
    name: ROUTE,
    render: () => <Screens app={app} />,
  })
  const alerts = watchAlerts(context, ask, {
    covering: () => context.ui.router.current()?.name === ROUTE,
    busy,
  })
  return {
    // "" where the screens took the request, else why they cannot open.
    async open(sessionID) {
      const problem = await answers(ask)
      if (problem) return problem
      const route = context.ui.router.current()
      // The user went somewhere else while the channel was asked: stay there.
      if (route.type !== "session" || route.sessionID !== sessionID) return ""
      back = { ...route }
      setAway("")
      app.go({ name: "runs" })
      context.ui.router.navigate({ type: "plugin", name: ROUTE })
      return ""
    },
    close: () => { alerts.stop(); unregister() },
  }
}

function colors(context) {
  const text = () => context.theme?.text
  const feedback = (key) => () => text()?.feedback?.[key]?.base ?? text()?.base
  return {
    base: () => text()?.base,
    muted: () => text()?.muted ?? text()?.base,
    warn: feedback("warning"),
    error: feedback("error"),
    good: feedback("success"),
    info: feedback("info"),
  }
}

// One terminal row, cut with an ellipsis: chrome never wraps and pushes text out.
function Line(props) {
  return (
    <box height={1} flexShrink={0}>
      <text wrapMode="none" truncate fg={props.fg}>{props.children}</text>
    </box>
  )
}

// What is said to the user goes on to further rows: cut short, it would lose its
// end. It is wrapped here, so that no text wraps by itself.
function Message(props) {
  const rows = createMemo(() => wrapRows(props.text, props.app.width()))
  return (
    <For each={rows()}>
      {(row) => (
        <box height={1} flexShrink={0}>
          <text wrapMode="none" fg={props.fg}>{row.text}</text>
        </box>
      )}
    </For>
  )
}

function Note(props) {
  return (
    <Show when={props.app.note()}>
      <Message app={props.app} text={props.app.note()?.text} fg={props.color[props.app.note()?.tone ?? "base"]()} />
    </Show>
  )
}

// Route keys: [bind, run, acts]. While the host may still be drawn over the
// screens, the first key only says they are in sight again, and one that would
// act does nothing. A note is said once: the next key puts it away.
function useKeys(app, commands, returned, options = {}) {
  app.context.keymap.layer(() => ({
    ...options,
    commands: commands.map(([bind, run, acts]) => ({
      bind,
      run: () => {
        app.say()
        if (app.away()) {
          app.setAway("")
          returned?.()
          if (acts) return
        }
        run()
      },
    })),
  }))
}

// Run `load` now and every second while the screen is up, never twice at once.
function poll(load) {
  let busy = false
  let stopped = false
  const tick = async () => {
    if (busy || stopped) return
    busy = true
    try {
      await load()
    } finally {
      busy = false
    }
  }
  void tick()
  const timer = setInterval(tick, POLL_MS)
  timer.unref?.()
  onCleanup(() => { stopped = true; clearInterval(timer) })
}

// The last good reply of one read, and why the newest one failed.
function live(app, action, payload) {
  const [data, setData] = createSignal()
  const [error, setError] = createSignal("")
  let shown
  poll(async () => {
    const reply = await app.ask(action, payload)
    if (!reply.ok) return setError(reply.error)
    setError("")
    const text = JSON.stringify(reply.data)
    if (text === shown) return
    shown = text
    setData(reply.data)
  })
  return [data, error]
}

// The measured size of a box; its rows are drawn to fit exactly that.
function measured() {
  let element
  const [size, setSize] = createSignal({ width: 0, height: 0 })
  const measure = () => {
    if (!element) return
    const { width, height } = element
    if (width !== size().width || height !== size().height) setSize({ width, height })
  }
  const timer = setInterval(measure, TICK_MS)
  timer.unref?.()
  onCleanup(() => clearInterval(timer))
  return { size, ref: (value) => { element = value }, element: () => element }
}

function Screens(props) {
  const app = props.app
  const color = colors(app.context)
  const view = () => app.view()
  const root = measured()
  app.width = () => Math.max(0, root.size().width - 2) || 1000 // until measured
  return (
    <box ref={root.ref} flexDirection="column" width="100%" height="100%" paddingLeft={1} paddingRight={1}>
      <ErrorBoundary fallback={() => <Broken app={app} color={color} />}>
        <Show when={view().name === "runs"}>
          <Runs app={app} color={color} />
        </Show>
        <Show when={view().name === "goal"}>
          <Goal app={app} color={color} />
        </Show>
        <Show when={view().name === "run" ? view().runID : false} keyed>
          {(runID) => <Run app={app} color={color} runID={runID} />}
        </Show>
        <Show when={view().name === "read" ? view().doc : false} keyed>
          {(doc) => <Reader app={app} color={color} doc={doc} />}
        </Show>
      </ErrorBoundary>
    </box>
  )
}

// What the channel sent could not be drawn.
function Broken(props) {
  const app = props.app
  useKeys(app, [["escape,q", () => app.leave()]])
  return <Message app={app} fg={props.color.error()} text="Factory's data could not be shown. esc back" />
}

function Runs(props) {
  const { app, color } = props
  const [snapshot, error] = live(app, "orch_snapshot", {})
  const rows = createMemo(() => (snapshot() ? runRows(snapshot()) : []))
  const at = () => Math.max(0, rows().findIndex((row) => row.id === app.selected()))
  const move = (by) => {
    const row = rows()[Math.max(0, Math.min(rows().length - 1, at() + by))]
    if (row) app.setSelected(row.id)
  }
  // The highlighted run is held by its ID, so a list that reorders keeps it.
  createEffect(() => { if (!rows().some((row) => row.id === app.selected())) move(0) })
  const offline = () => error() === "unavailable"
  const finished = () => (snapshot()?.runs ?? []).some(removable)
  let asking = false
  let gone = false
  onCleanup(() => { gone = true })
  const models = async () => {
    if (asking) return
    asking = true
    try {
      await showModels(app, () => gone)
    } finally {
      asking = false
    }
  }
  const newGoal = () => startFactory(app, offline(), (latest) => {
    if (gone) return
    if (latest.unavailable !== null) return app.say(`${unavailableText(latest)} Nothing was started.`, "error")
    app.go({ name: "goal" })
  })
  const body = measured()
  // Keep the selected row, with its heading, on screen.
  const lines = createMemo(() => rows().flatMap((row, index) => [
    ...(row.heading ? [{ heading: row.heading }] : []),
    { row, index },
  ]))
  const first = () => {
    const height = body.size().height
    const selectedLine = lines().findIndex((line) => line.index === at())
    return Math.max(0, Math.min(selectedLine - height + 2, lines().length - height))
  }
  useKeys(app, [
    ["up,k", () => move(-1)],
    ["down,j", () => move(1)],
    ["return", () => { const row = rows()[at()]; if (row) app.go({ name: "run", runID: row.id }) }],
    ["n", () => { void newGoal() }, true],
    ["s", () => { if (offline()) void startFactory(app, true) }, true],
    ["c", () => { if (!offline()) clearFinished(app, snapshot()) }, true],
    ["o", () => { void models() }],
    ["escape,q", () => app.leave()],
  ])
  const footer = () => (offline()
    ? "n new goal (starts Factory) · s start it · esc back"
    : `↑↓ · enter open · n new goal · o models${finished() ? " · c clear" : ""} · esc back`)
  return (
    <box flexDirection="column" flexGrow={1}>
      <Line fg={color.base()}>
        <b>Factory</b>{snapshot() && !offline() ? ` · ${headerText(snapshot())}` : ""}
      </Line>
      <Show when={snapshot() && unavailableText(snapshot())}>
        <Message app={app} fg={color.warn()} text={unavailableText(snapshot())} />
      </Show>
      <Show when={offline()}>
        <Message app={app} fg={color.warn()} text="Factory is not running here. Saved runs show once it starts." />
      </Show>
      <Show when={error() && !offline()}>
        <Message app={app} fg={color.error()} text={errorText(error())} />
      </Show>
      <Note app={app} color={color} />
      <box ref={body.ref} flexDirection="column" flexGrow={1} flexBasis={0} overflow="hidden" marginTop={1}>
        <Show when={snapshot() && !offline() && !rows().length}>
          <Line fg={color.muted()}>No runs yet. n starts one.</Line>
        </Show>
        <For each={offline() ? [] : lines().slice(first(), first() + body.size().height)}>
          {(line) => (
            <Show when={line.row} fallback={<Line fg={color.muted()}>{line.heading}</Line>}>
              <Line fg={line.index === at() ? color.info() : color.base()}>
                {line.index === at() ? "❯ " : "  "}{line.row.title}
                <span style={{ fg: color.muted() }}>{line.row.detail ? ` · ${line.row.detail}` : ""}</span>
              </Line>
            </Show>
          )}
        </For>
      </box>
      <Message app={app} fg={color.muted()} text={footer()} />
    </box>
  )
}

function Goal(props) {
  const { app, color } = props
  let input
  let gone = false
  let choosing = false
  const keep = () => { if (input) app.draft.goal = input.plainText }
  const timer = setInterval(keep, 200)
  timer.unref?.()
  onCleanup(() => { gone = true; clearInterval(timer) })
  const submit = async () => {
    if (choosing || app.busy()) return
    keep()
    const goal = normalize(app.draft.goal).trim()
    const problem = textProblem(goal, GOAL_BYTES)
    if (problem) {
      return app.say(problem === "empty" ? "Write the goal first." : `The goal is over ${GOAL_BYTES} bytes.`, "warn")
    }
    choosing = true
    try {
      await chooseRun(app, goal, () => gone)
    } finally {
      choosing = false
    }
  }
  // No bare-letter keys here: a key layer takes them before the text field.
  useKeys(app, [
    ["ctrl+s", () => { void submit() }, true],
    ["return", () => { input?.newLine() }],
    ["escape", () => { keep(); app.go({ name: "runs" }) }],
  ], undefined, { priority: 10 })
  return (
    <box flexDirection="column" flexGrow={1}>
      <Line fg={color.base()}><b>New goal</b></Line>
      <Message app={app} fg={color.muted()} text="What should the agents do? Several lines and paste are fine." />
      <Note app={app} color={color} />
      <box border borderColor={color.muted()} flexGrow={1} flexBasis={0} marginTop={1}>
        <textarea
          ref={(element) => { input = element; setTimeout(() => element.focus(), 0) }}
          initialValue={app.draft.goal} textColor={color.base()} width="100%" height="100%"
        />
      </box>
      <Message app={app} fg={color.muted()} text="ctrl+s choose models · enter new line · esc back" />
    </box>
  )
}

function Run(props) {
  const { app, color, runID } = props
  const [reply, error] = live(app, "orch_run", { run_id: runID, extras: true, rounds: true, replies: true, said: true, messages: true })
  const run = () => reply()?.run
  const body = measured()
  const [top, setTop] = createSignal(0)
  const rows = createMemo(() => (run() ? runLines(run()).flatMap((line) =>
    wrapRows(line.text, body.size().width).map((row) => ({ text: row.text, tone: line.tone }))) : []))
  const last = () => Math.max(0, rows().length - body.size().height)
  const start = () => Math.min(top(), last())
  const scroll = (by) => setTop(Math.max(0, Math.min(last(), start() + by)))
  const page = () => Math.max(1, body.size().height - 1)

  const reads = {
    p: (now) => readDocument(app, "plan", now),
    r: (now) => readDocument(app, "result", now),
    d: (now) => readDocument(app, "diff", now),
    n: (now) => readDocument(app, "notes", now),
    w: (now) => void pickQuestion(app, now),
    t: (now) => void pickTranscript(app, now.run),
    o: (now) => void pickOutput(app, now),
  }
  // Each acts on the run as it is on screen now.
  const changes = {
    y: (now) => void apply(app, now),
    z: (now) => void pause(app, now),
    g: (now) => void message(app, now),
    e: (now) => void retry(app, now),
    f: (now) => void fix(app, now),
    m: (now) => void move(app, now),
    v: (now) => void verify(app, now),
    s: (now) => void stop(app, now),
    x: (now) => void discard(app, now),
    "shift+x": (now) => void remove(app, now),
  }
  const bound = (table, acts) => Object.entries(table)
    .map(([bind, show]) => [bind, () => { if (reply()) show(reply()) }, acts])
  useKeys(app, [
    ["up,k", () => scroll(-1)],
    ["down,j", () => scroll(1)],
    ["pageup,b", () => scroll(-page())],
    ["pagedown,space", () => scroll(page())],
    ...bound(reads, false),
    ...bound(changes, true),
    ["escape,q", () => app.go({ name: "runs" })],
  ])

  const shown = () => (run() ? [
    run().plan && (approvable(run()) ? "p plan (approve)" : "p plan"),
    run().result && "r results",
    run().result?.files.length && "d changes",
    run().requests.length && "w waiting",
    run().agents.length && "t transcript",
    checksWithOutput(run()).length && "o output",
    run().notes.length && "n notes",
  ].filter(Boolean).join(" · ") : "")
  const hidden = () => rows().length - body.size().height - start()
  const offered = () => (run() ? [
    hidden() > 0 && `${counted(hidden(), "more row")} (↓)`,
    stoppable(run()) && (run().paused ? "z resume" : "z pause"),
    builders(run()).length && "g message",
    offeredFor(run(), "retry").length && "e retry",
    stoppable(run()) && (running(run()) ? "s stop round"
      : offeredFor(run(), "drop").length ? "s stop or drop" : "s stop"),
    fixable(run()) && "f fix",
    offeredRound(run(), "move") && "m move",
    offeredRound(run(), "verify") && "v verify",
    appliable(run()) && "y apply",
    discardable(run()) && "x discard",
    removable(run()) && "X remove",
    "esc runs",
  ].filter(Boolean).join(" · ") : "esc runs")

  return (
    <box flexDirection="column" flexGrow={1}>
      <Line fg={color.base()}><b>{run() ? runTitle(run()) : visible(runID)}</b></Line>
      <Line fg={color.muted()}>{visible(runID)}{run() ? ` · ${visible(run().state.replaceAll("_", " "))}` : ""}</Line>
      <Show when={error()}>
        <Message app={app} fg={color.error()} text={errorText(error())} />
      </Show>
      <Note app={app} color={color} />
      <box ref={body.ref} flexDirection="column" flexGrow={1} flexBasis={0} overflow="hidden" marginTop={1}>
        <For each={rows().slice(start(), start() + body.size().height)}>
          {(row) => (
            <box height={1} flexShrink={0}>
              <text wrapMode="none" fg={color[row.tone]()}>{row.text}</text>
            </box>
          )}
        </For>
      </box>
      <Message app={app} fg={color.muted()} text={shown()} />
      <Message app={app} fg={color.muted()} text={offered()} />
    </box>
  )
}

// ---- changes ---------------------------------------------------------------------

// One change: sent once, and said on the screen it leads to.
async function perform(app, send, done, then) {
  if (app.busy()) return
  app.setBusy(true)
  const view = app.view()
  let outcome
  try {
    outcome = await send()
  } finally {
    app.setBusy(false)
  }
  if (app.view() === view) then?.(outcome) // unless the user has moved on
  app.say(outcome.ok ? done : outcome.text, outcome.ok ? "good" : "error")
}

// A change chosen in a dialog: the run is read again, as it may have moved on.
async function change(app, runID, offered, send, done, moved, then) {
  const reply = await readRun(app, runID)
  if (!reply.ok) return app.say(`${errorText(reply.error)} Nothing was changed.`, "error")
  if (!offered(reply.data.run)) return app.say(moved, "warn")
  await perform(app, send, done, then)
}

async function choose(app, title, options, { current, search = false } = {}) {
  const picked = app.context.ui.dialog.select({
    title,
    options,
    ...(current === undefined ? {} : { current }),
    // Only a search narrows a list; typed or pasted text moves nothing else.
    search: search
      ? (query, all) => {
        const words = query.toLowerCase().split(/\s+/).filter(Boolean)
        return all.filter((option) =>
          words.every((word) => `${option.title} ${option.description}`.toLowerCase().includes(word)))
      }
      : (_, all) => all,
  })
  app.context.ui.dialog.set({ size: "large" })
  return picked
}

const prompt = (app, title, placeholder, value) =>
  app.context.ui.dialog.prompt({ title, placeholder, ...(value ? { value } : {}) })

// The host draws its confirmation over the screens: they count as covered.
async function apply(app, { run, generation }) {
  if (!appliable(run) || app.busy()) return
  app.setAway("apply confirmation")
  app.say("Waiting for the confirmation on this computer…", "info")
  const send = async () => {
    const outcome = await applyRun(app.ask, run, generation)
    if (confirmationGone(outcome)) app.setAway("")
    return outcome.ok ? outcome : { ...outcome, text: outcome.text.replace("RUN_ID", visible(run.id)) }
  }
  await perform(app, send, "Apply requested. The run shows the outcome.")
}

async function pause(app, { run, generation }) {
  if (!stoppable(run)) return
  const action = run.paused ? "orch_resume" : "orch_pause"
  await perform(app, () => write(app.ask, action, { run_id: run.id }, generation),
    run.paused ? "Resumed." : "Paused.")
}

async function message(app, { run, generation }) {
  const agents = builders(run)
  if (!agents.length || app.busy()) return
  const id = agents.length === 1 ? agents[0].id : await choose(app, "Message which agent?",
    agents.map((agent) => ({ title: visible(agent.name), value: agent.id, description: agentWord(agent) })))
  const agent = agents.find((item) => item.id === id)
  if (!agent) return
  const typed = await prompt(app, `Message the ${visible(agent.name)} agent`, "Enter sends it · esc cancels")
  if (typeof typed !== "string") return
  const text = normalize(typed).trim()
  const problem = textProblem(text, MESSAGE_BYTES)
  if (problem) {
    return app.say(problem === "long" ? "The message is too long. Nothing was sent." : "Nothing was sent.", "warn")
  }
  await change(app, run.id, (latest) => builders(latest).some((item) => item.id === id),
    () => write(app.ask, "orch_message", { run_id: run.id, agent_id: id, text }, generation),
    "Message sent. Notes show its delivery.", "That agent has already finished. Nothing was sent.")
}

async function stop(app, { run, generation }) {
  if (!stoppable(run) || app.busy()) return
  if (running(run)) {
    const sure = await choose(app, "Stop this round?",
      confirmOptions("Keep it running", "Stop round", "The previous result is kept"))
    if (sure !== "act") return
    return change(app, run.id, stoppable, () => write(app.ask, "orch_stop", { run_id: run.id }, generation),
      "Stop requested.", "The round can no longer be stopped.")
  }
  const choice = await choose(app, "Stop what?", stopOptions(run))
  if (choice === undefined || choice === "keep") return
  if (choice === "run") {
    return change(app, run.id, stoppable, () => write(app.ask, "orch_stop", { run_id: run.id }, generation),
      "Stop requested.", "The run can no longer be stopped.")
  }
  const id = choice.slice("agent:".length)
  await change(app, run.id, (latest) => stoppableAgents(latest).some((agent) => agent.id === id),
    () => write(app.ask, "orch_stop_agent", { run_id: run.id, agent_id: id }, generation),
    "Agent stopped; its task is skipped.", "That agent has already finished.")
}

async function retry(app, { run, generation }) {
  const agents = offeredFor(run, "retry")
  if (!agents.length || app.busy()) return
  const id = agents.length === 1 ? agents[0].id : await choose(app, "Retry which agent?",
    agents.map((agent) => ({ title: visible(agent.name), value: agent.id, description: failureText(agent) })))
  const agent = agents.find((item) => item.id === id)
  if (!agent) return
  const label = `the ${visible(agent.name)} agent`
  const sure = await choose(app, `Retry ${label}?`, confirmOptions("Not now", "Retry", RETRY_SHORT))
  if (sure !== "act") return
  const typed = await prompt(app, `A message for ${label}`, "Optional · enter starts the retry · esc cancels")
  if (typeof typed !== "string") return
  const text = normalize(typed).trim()
  if (text && textProblem(text, MESSAGE_BYTES)) return app.say("The message is too long. Nothing was sent.", "warn")
  await change(app, run.id,
    (latest) => offeredFor(latest, "retry").some((item) => item.id === id && item.attempt === agent.attempt),
    () => retryAgent(app.ask, run, agent, text, generation),
    `Attempt ${agent.attempt + 1} requested.`, "That task cannot be retried now. Nothing was sent.")
}

async function fix(app, { run, generation }) {
  if (!fixable(run) || app.busy()) return
  const sure = await choose(app, `Start fix round ${fixRounds(run) + 1} of ${ROUNDS}?`,
    confirmOptions("Not now", "Start round", FIX_SHORT))
  if (sure !== "act") return
  const request = await fixRequest(app, run)
  if (!request) return
  await change(app, run.id, (latest) => sameRound(latest, "fix", run), async () => {
    const outcome = await fixRun(app.ask, run, request, generation)
    // It may have started: what was typed is not offered again.
    if (outcome.ok || outcome.uncertain) app.draft.fix = undefined
    return outcome
  }, `Fix round ${fixRounds(run) + 1} requested.`, "A fix round cannot be started now. Nothing was sent.")
}

// What a fix round is asked, or `undefined` when left. Ticks and typed text are
// kept for this result until they were sent.
async function fixRequest(app, run) {
  const unused = unusedRequest(run.result)
  if (unused) {
    const again = await choose(app, "Send the last fix request again?", [
      { title: "Send it again", value: "again", description: requestSummary(unused) },
      { title: "Write another", value: "other" },
    ])
    if (again === undefined) return
    if (again === "again") {
      const message = normalize(unused.message).trim()
      if (message && textProblem(message, MESSAGE_BYTES)) {
        return app.say("The message is too long. Nothing was sent.", "warn")
      }
      return { ...unused, message }
    }
  }
  const key = `${run.id} ${run.result.head}`
  if (app.draft.fix?.key !== key) app.draft.fix = { key, picked: new Set(), comments: [], message: "" }
  const draft = app.draft.fix
  if (!await pickFindings(app, run.result, draft.picked) || !await writeComments(app, draft.comments)) return
  const findings = numberedFindings(run.result).map((item) => item.pick)
    .filter((pick) => draft.picked.has(pickKey(pick)))
  const needed = needsMessage(run) && !findings.length && !draft.comments.length
  const typed = await prompt(app, needed ? "What should the fixer change?" : "A message for the fixer",
    `${needed ? "Required" : "Optional"} · enter starts the round · esc cancels`, draft.message)
  if (typeof typed !== "string") return
  const message = normalize(typed).trim()
  if (needed && !message) return app.say("Say what to change. Nothing was sent.", "warn")
  if (message && textProblem(message, MESSAGE_BYTES)) {
    return app.say("The message is too long. Nothing was sent.", "warn")
  }
  draft.message = message
  return { message, comments: draft.comments, findings }
}

// Ticks in `picked` the findings to settle; false when left.
async function pickFindings(app, result, picked) {
  if (!numberedFindings(result).length) return true
  let current = ""
  for (;;) {
    const key = await choose(app, "Settle only which findings?", findingOptions(result, picked), { current })
    if (key === undefined) return false
    if (!key) return true
    if (picked.has(key)) picked.delete(key)
    else if (picked.size < PICKED) picked.add(key)
    else app.say(`Pick at most ${PICKED} findings.`, "warn")
    current = key
  }
}

// Adds, edits and removes the diff comments in `comments`; false when left.
async function writeComments(app, comments) {
  for (;;) {
    const at = await choose(app, "Comments on the diff", commentOptions(comments))
    if (at === undefined) return false
    if (at < 0) return true
    const old = comments[at]
    let title = old ? "Edit the comment (empty removes it)" : "Add a comment"
    let value = old && commentLine(old)
    for (;;) {
      const typed = await prompt(app, title, COMMENT_FORMAT, value)
      if (typeof typed !== "string") break
      value = normalize(typed).trim()
      const [added, problem] = value ? parseComments(value) : [[], ""]
      if (!problem && comments.length - (old ? 1 : 0) + added.length <= COMMENTS) {
        comments.splice(at, old ? 1 : 0, ...added)
        break
      }
      title = problem || `Give at most ${COMMENTS} comments.`
    }
  }
}

// Whether the round read on screen can still be started as it was read.
const sameRound = (latest, kind, run) => offeredRound(latest, kind) &&
  latest.result?.head === run.result.head && roundNumber(latest) === roundNumber(run)

async function move(app, { run, generation }) {
  if (!offeredRound(run, "move") || app.busy()) return
  const sure = await choose(app, "Move onto your newer commit?", confirmOptions("Not now", "Move", FIX_SHORT))
  if (sure !== "act") return
  await change(app, run.id, (latest) => sameRound(latest, "move", run),
    () => startRound(app.ask, "move", run, generation),
    "Move requested.", "The result cannot be moved now. Nothing was sent.")
}

async function verify(app, { run, generation }) {
  if (!offeredRound(run, "verify") || app.busy()) return
  const sure = await choose(app, "Verify this result again?",
    confirmOptions("Not now", "Verify again", VERIFY_SHORT))
  if (sure !== "act") return
  await change(app, run.id, (latest) => sameRound(latest, "verify", run),
    () => startRound(app.ask, "verify", run, generation),
    "Verification requested.", "The result cannot be verified now. Nothing was sent.")
}

async function discard(app, { run, generation }) {
  if (!discardable(run) || app.busy()) return
  const lost = run.state === "ready" || keepsWork(run) ? "Its changes, diff and findings are removed for good"
    : "Anything it still keeps is removed"
  const choice = await choose(app, `Discard ${runTitle(run)}?`, confirmOptions("Keep it", "Discard", lost))
  if (choice !== "act") return
  await change(app, run.id, discardable, () => write(app.ask, "orch_discard", { run_id: run.id }, generation),
    "Discarded. Your checkout is not changed.", "The run changed. Nothing was discarded.")
}

async function remove(app, { run, generation }) {
  if (!removable(run) || app.busy()) return
  // A dialog cuts a longer line.
  const lost = keepsWork(run) ? "Record and kept changes go for good" : "Its record goes for good"
  const choice = await choose(app, `Remove ${runTitle(run)} from the list?`,
    confirmOptions("Keep it", "Remove", `${lost}. ${REPORTS_KEPT_TEXT}`))
  if (choice !== "act") return
  await change(app, run.id, removable, () => write(app.ask, "orch_delete", { run_id: run.id, kept: keepsWork(run) }, generation),
    "Removed from the list.", "The run changed. Nothing was removed.", (outcome) => {
      if (outcome.ok) app.go({ name: "runs" })
    })
}

const still = (text) => () => createDocument(async () => ({ ok: true, text, next: null }))

// Exactly the runs that are listed for the user to read are removed.
function clearFinished(app, snapshot) {
  const runs = snapshot?.runs.filter(removable) ?? []
  if (!runs.length) return
  const ids = runs.map((run) => run.id)
  app.go({
    name: "read",
    doc: {
      title: "Clear finished runs",
      load: still(clearText(runs)),
      back: () => app.go({ name: "runs" }),
      actions: [{
        key: "c",
        label: "remove them",
        run: () => perform(app, () => write(app.ask, "orch_clear", { run_ids: ids }, snapshot.generation),
          "Finished runs removed.", () => app.go({ name: "runs" })),
      }],
    },
  })
}

// Only for a key that says it starts Factory.
async function startFactory(app, offline, then) {
  if (app.busy()) return
  app.setBusy(true)
  if (offline) app.say("Starting Factory…", "info")
  let reply
  try {
    reply = await ensureFactory(app.ask)
  } finally {
    app.setBusy(false)
  }
  if (!reply.ok) return app.say(refusedText(reply.error), "error")
  app.say()
  then?.(reply.data)
}

// ---- a new goal ------------------------------------------------------------------

async function readModels(app, moved) {
  app.say("Reading the model list…", "info")
  let reply = await app.ask("orch_models")
  for (let attempt = 0; !moved() && reply.ok && reply.data.state === "loading" && attempt < 60; attempt++) {
    await new Promise((resolve) => setTimeout(resolve, POLL_MS))
    reply = await app.ask("orch_models")
  }
  if (moved()) return
  if (!reply.ok || reply.data.state !== "ready") return app.say("The model list could not be read.", "error")
  app.say()
  return modelList(reply.data.models)
}

const modelOptions = (models) => models.map((item) => ({
  title: item.label || item.model, value: item.id,
  description: item.supported ? item.model : `${item.model} · not usable`,
}))

// A long list leaves variants out: they are asked for per model.
async function variantsFor(app, item) {
  const own = await app.ask("orch_models", { model: item.id })
  return own.ok ? variantsOf(own.data.models, item.id) : item.variants
}

// A model and then its variant; `undefined` when left without choosing. `same`
// names a first entry that chooses none, "".
async function pickModel(app, title, models, current = "", same) {
  const [base, variant = ""] = current.split("#")
  const options = [...(same ? [{ title: same, value: "" }] : []), ...modelOptions(models)]
  const id = await choose(app, title, options, { current: base || undefined, search: true })
  if (same && id === "") return id
  const item = models.find((entry) => entry.id === id)
  if (!item) return
  const variants = await variantsFor(app, item)
  if (!variants.length) return id
  const picked = await choose(app, `Variant of ${item.label || item.model}`,
    [{ title: "Model default", value: "" }, ...variants.map((value) => ({ title: visible(value), value }))],
    { current: id === base ? variant : "" })
  if (picked === undefined) return
  return picked ? `${id}#${picked}` : id
}

const ROLES = [["planner", "planner"], ["builder", "builders"], ["reviewer", "reviewers"]]

// What a run may have besides: each entry changes one of `chosen`.
async function pickOptions(app, models, chosen) {
  let current = ""
  for (;;) {
    const choice = await choose(app, "More options", runOptions(chosen), { current })
    if (choice === undefined) return
    if (!choice) return chosen
    if (choice === "reviewer2") {
      const model = await pickModel(app, "Second reviewer model", models, chosen.reviewer2, "Same as the first")
      if (model !== undefined) chosen.reviewer2 = model
    } else chosen[choice] = !chosen[choice]
    current = choice
  }
}

async function chooseRun(app, goal, moved) {
  const models = (await readModels(app, moved))?.filter((item) => item.supported)
  if (!models) return
  if (!models.length) return app.say(refusedText("orch-models"), "error")
  const picked = {}
  let previous
  for (const [role, label] of ROLES) {
    const model = await pickModel(app, `Model for the ${label}`, models, app.draft.models[role] ?? previous)
    if (model === undefined || moved()) return
    picked[role] = previous = model
  }
  const agents = await choose(app, "Agents at once", AGENT_OPTIONS, { current: 3 })
  if (agents === undefined || moved()) return
  const approval = await choose(app, "Before agents start", APPROVAL_OPTIONS)
  if (approval === undefined || moved()) return
  const permissions = await choose(app, "Agent permissions", PERMISSION_OPTIONS)
  if (permissions === undefined || moved()) return
  const kept = app.draft.models.reviewer2 ?? ""
  const reviewer2 = models.some((item) => item.id === kept.split("#")[0]) ? kept : ""
  const options = await pickOptions(app, models, { reviewer2, web: false, askFirst: false })
  if (!options || moved()) return
  app.draft.models = { ...picked, reviewer2: options.reviewer2 }
  const inputs = {
    goal, approval, permissions, max_agents: agents,
    planner_model: picked.planner, builder_model: picked.builder, reviewer_model: picked.reviewer,
    ...startOptions(picked.reviewer, options),
  }
  app.go({
    name: "read",
    doc: {
      title: "Start this run?",
      load: still(startText(inputs)),
      // While it is being sent, the goal is not opened again.
      back: () => app.go({ name: app.busy() ? "runs" : "goal" }),
      actions: [{
        key: "s",
        label: "start",
        run: () => perform(app, async () => {
          const outcome = await startRun(app.ask, inputs)
          // It may have started: typing the goal again is a deliberate second start.
          // Settled here, as the user may have left the screen.
          if (outcome.ok || outcome.uncertain) app.draft.goal = ""
          if (outcome.ok) app.setSelected(outcome.data.run_id)
          return outcome
        }, "", (outcome) => { // the run's own screen says that it started
          if (outcome.ok) return app.go({ name: "run", runID: outcome.data.run_id })
          app.go({ name: outcome.uncertain ? "runs" : "goal" })
        }),
      }],
    },
  })
}

// ---- reading ---------------------------------------------------------------------

function answerActions(app, { run, generation }, request) {
  const send = (answer, text, done) => perform(app,
    () => write(app.ask, "orch_answer", { run_id: run.id, request_id: request.id, answer, message: text }, generation),
    done, () => app.go({ name: "run", runID: run.id }))
  if (request.kind === "question") {
    const answer = async () => {
      const typed = await prompt(app, "Answer the planner", "Enter sends it · esc cancels")
      if (typeof typed !== "string") return
      const text = normalize(typed).trim()
      const problem = textProblem(text, ANSWER_BYTES)
      if (problem) {
        return app.say(problem === "empty" ? "Type an answer, or skip the question. Nothing was sent."
          : "The answer is too long. Nothing was sent.", "warn")
      }
      await send("once", text, "Answered.")
    }
    return [
      { key: "a", label: "answer", run: answer },
      { key: "d", label: "skip", anytime: true, run: () => send("deny", "", "Skipped.") },
    ]
  }
  const deny = async () => {
    const typed = await prompt(app, "Deny", "Optional reply · Enter denies · esc cancels")
    if (typeof typed !== "string") return
    const text = normalize(typed).trim()
    if (textProblem(text, ANSWER_BYTES) === "long") return app.say("The reply is too long. Nothing was sent.", "warn")
    await send("deny", text, "Denied.")
  }
  const allowed = answersFor(request)
  return [
    allowed.includes("once") && (asked(request)
      ? { key: "o", label: "approve", run: () => send("once", "", "Approved.") }
      : { key: "o", label: "allow once", run: () => send("once", "", "Allowed once.") }),
    allowed.includes("run") &&
      { key: "shift+r", label: "allow for this run", run: () => send("run", "", "Allowed for this run.") },
    // Denying allows nothing, so it needs no reading.
    { key: "d", label: "deny", anytime: true, run: deny },
  ].filter(Boolean)
}

function approveAction(app, { run, generation }) {
  return {
    key: "a",
    label: "approve and start the agents",
    run: () => perform(app,
      () => write(app.ask, "orch_approve", { run_id: run.id, plan_revision: run.plan.revision }, generation),
      "Plan approved. Agents are starting.", () => app.go({ name: "run", runID: run.id })),
  }
}

// Asking the planner to change a waiting plan approves nothing, so it needs no
// reading.
function reviseAction(app, { run, generation }) {
  return {
    key: "c",
    label: "ask for changes",
    anytime: true,
    run: async () => {
      const typed = await prompt(app, "Ask for changes to the plan", "Enter sends it · esc cancels")
      if (typeof typed !== "string") return
      const comment = normalize(typed).trim()
      const problem = textProblem(comment, MESSAGE_BYTES)
      if (problem) {
        return app.say(problem === "long" ? "The comment is too long. Nothing was sent." : "Nothing was sent.", "warn")
      }
      await perform(app, () => write(app.ask, "orch_revise",
        { run_id: run.id, plan_revision: run.plan.revision, comment }, generation),
      "Changes asked for. The planner revises the plan.", () => app.go({ name: "run", runID: run.id }))
    },
  }
}

// One text about the run of an `orch_run` reply, in the pager, with what may be
// done once it was read. Nothing opens where the run has no such text.
function readDocument(app, kind, reply, id) {
  const { run } = reply
  const title = (heading) => `${heading} · ${runTitle(run)}`
  const document = {
    plan: () => run.plan && {
      title: title("Plan"), load: still(planText(run.plan, run.system_installs)),
      actions: approvable(run) ? [approveAction(app, reply), reviseAction(app, reply)] : [],
    },
    result: () => run.result && { title: title("Results"), load: still(resultText(run)) },
    diff: () => run.result?.files.length &&
      { title: title("Changes"), diff: true, load: () => diffPages(app.ask, run.id, run.result.head) },
    output: () => run.result && { title: `Output · ${visible(id)}`, load: () => outputPages(app.ask, run.id, id) },
    question: () => {
      const request = run.requests.find((item) => item.id === id)
      return request && {
        title: title("Waiting for you"), load: still(questionText(run, request)),
        actions: answerActions(app, reply, request),
      }
    },
    notes: () => run.notes.length && { title: title("Notes"), load: still(notesText(run.notes)) },
  }[kind]()
  if (!document) return false
  const opened = binding[kind](reply, id)
  app.go({
    name: "read",
    doc: {
      ...document, kind, id, runID: run.id,
      changed: (latest) => binding[kind](latest, id) !== opened,
      back: () => app.go({ name: "run", runID: run.id }),
    },
  })
  return true
}

async function pickQuestion(app, reply) {
  const { run } = reply
  if (!run.requests.length) return
  const id = run.requests.length === 1 ? run.requests[0].id : await choose(app, "Which question?",
    run.requests.map((request) => ({ title: questionTitle(run, request), value: request.id })))
  if (id !== undefined) readDocument(app, "question", reply, id)
}

// A pager over one text, loaded page by page as it is read. It counts the rows
// that were on screen with nothing over them; what a text allows waits for all.
function Reader(props) {
  const { app, color, doc } = props
  const source = doc.load()
  const wrap = createWrapper()
  const body = measured()
  const [text, setText] = createSignal("")
  const [more, setMore] = createSignal(true)
  const [epoch, setEpoch] = createSignal(0)
  const [error, setError] = createSignal("")
  const [top, setTop] = createSignal(0)
  const [seen, setSeen] = createSignal()
  const [latest, setLatest] = createSignal()
  const [now, setNow] = createSignal(Date.now())
  // `end` on a text still arriving: the rest is loaded first.
  const [toEnd, setToEnd] = createSignal(false)
  const stale = () => latest() !== undefined && doc.changed(latest())
  const rows = createMemo(() => wrap(text(), body.size().width, { diff: doc.diff, epoch: epoch() }))
  const height = () => body.size().height
  const last = () => Math.max(0, rows().length - height())
  const at = () => clampTop(top(), rows().length, height())
  const read = () => Math.min(seen()?.high ?? 0, rows().length)
  // A dialog, anything drawn over the rows, or the host's screen, unseen from here.
  const hidden = () => Boolean(app.away()) || app.context.keymap.mode.current() !== "base" ||
    covered(app.context.renderer, body.element(), rows().slice(at(), at() + height()).map((row) => row.text))

  const load = async () => {
    const failed = await source.load()
    setError(failed ?? "")
    setText(source.text())
    setMore(source.more())
    setEpoch(source.epoch())
  }
  let asked = 0
  let busy = false
  const timer = setInterval(async () => {
    const time = Date.now()
    setNow(time)
    setSeen(track(seen(), {
      top: at(), width: body.size().width, height: height(), total: rows().length, epoch: epoch(),
      now: time, more: more(), covered: hidden,
    }))
    // The next page is asked for as its place comes near; a text that is still
    // being written is asked again now and then.
    if (toEnd() && !more()) {
      setTop(last())
      setToEnd(false)
    }
    const near = toEnd() || at() + 2 * height() >= rows().length
    if (busy || !(more() || doc.tail) || !near || time - asked < (error() || !more() ? POLL_MS : 0)) return
    busy = true
    asked = time
    try {
      await load()
    } finally {
      busy = false
    }
  }, TICK_MS)
  timer.unref?.()
  onCleanup(() => clearInterval(timer))
  if (doc.runID) {
    poll(async () => {
      const reply = await readRun(app, doc.runID)
      if (reply.ok) setLatest(reply.data)
    })
  }

  let pressing = false
  const press = async (action) => {
    if (pressing || app.busy() || !allows(action, gate(seen(), Date.now(), stale()))) return
    if (!action.anytime && hidden()) {
      return app.say("Something covers the text. Press the key again once it is gone.", "warn")
    }
    pressing = true
    try {
      if (doc.kind) {
        // Polled once a second: asked again, so an older text answers nothing.
        const reply = await readRun(app, doc.runID)
        if (!reply.ok) return app.say(`${errorText(reply.error)} Nothing was sent.`, "error")
        setLatest(reply.data)
        if (doc.changed(reply.data)) return
      }
      await action.run()
    } finally {
      pressing = false
    }
  }

  const scroll = (to) => { setToEnd(false); setTop(Math.max(0, Math.min(last(), to))) }
  const page = () => Math.max(1, height() - 1)
  useKeys(app, [
    ["up,k", () => scroll(at() - 1)],
    ["down,j", () => scroll(at() + 1)],
    ["pageup,b", () => scroll(at() - page())],
    ["pagedown,space", () => scroll(at() + page())],
    ["home", () => scroll(0)],
    ["end", () => setToEnd(true)],
    // Built again from the newest data; what was read of the old text is gone.
    ["r", () => { if (stale() && !(doc.kind && readDocument(app, doc.kind, latest(), doc.id))) doc.back() }],
    ["escape,q", () => doc.back()],
    ...(doc.actions ?? []).map((action) => [action.key, () => { void press(action) }, true]),
  ], () => setSeen(rearm(seen(), Date.now())))

  const listed = () => (doc.actions ?? []).map((action) => `${action.key} ${action.label}`).join(" · ")
  const status = () => {
    if (app.busy()) return { text: "Sending…", tone: color.info() }
    if (stale()) return { text: "This has changed since you opened it. r reads the new one.", tone: color.warn() }
    if (app.note()) return { text: app.note().text, tone: color[app.note().tone]() }
    if (error()) return { text: errorText(error()), tone: color.error() }
    if (toEnd() && more()) return { text: "Loading the rest…", tone: color.info() }
    if (app.away()) {
      return { text: `The ${app.away()} was opened: nothing counts until you press a key here.`, tone: color.warn() }
    }
    if (!more() && !text()) {
      return { text: doc.empty ?? (doc.tail ? "Nothing yet." : "There is nothing to show."), tone: color.muted() }
    }
    const state = gate(seen(), now(), false)
    if (state === "unread") {
      const count = `${read()} of ${rows().length}${more() ? "+" : ""} ${rows().length === 1 ? "row" : "rows"} seen`
      if (seen()?.blocked) return { text: `${count} · something covers the text`, tone: color.warn() }
      return doc.actions?.length ? { text: `Read to the end first: ${count}`, tone: color.warn() }
        : { text: count, tone: color.muted() }
    }
    if (!doc.actions?.length) {
      const all = doc.tail ? "All of it so far has been on screen." : "All of it has been on screen."
      return { text: all, tone: color.good() }
    }
    if (state === "arming") {
      return { text: `Unlocking in ${((ARM_MS - (now() - seen().doneAt)) / 1000).toFixed(1)} s`, tone: color.warn() }
    }
    return { text: listed(), tone: color.good(), lists: true }
  }
  const rowColor = (kind) => kind === "add" ? color.good() : kind === "del" ? color.error()
    : kind === "meta" ? color.info() : color.base()
  const place = () => `rows ${Math.min(at() + 1, rows().length)}–${Math.min(at() + height(), rows().length)}` +
    ` of ${rows().length}${more() ? "+" : ""} · ↑↓ space b · esc back`
  // What needs no reading is named below until the line above lists everything.
  const anytime = () => (stale() || status().lists ? "" : (doc.actions ?? []).filter((action) => action.anytime)
    .map((action) => ` · ${action.key} ${action.label}`).join(""))

  return (
    <box flexDirection="column" flexGrow={1}>
      <Line fg={color.base()}><b>{doc.title}</b></Line>
      <box ref={body.ref} flexDirection="column" flexGrow={1} flexBasis={0} overflow="hidden">
        <For each={rows().slice(at(), at() + height())}>
          {(row) => (
            <box height={1} flexShrink={0}>
              <text wrapMode="none" fg={rowColor(row.kind)}>{row.text}</text>
            </box>
          )}
        </For>
      </box>
      <Message app={app} fg={status().tone} text={status().text} />
      <Message app={app} fg={color.muted()} text={place() + anytime()} />
    </box>
  )
}

async function pickTranscript(app, run) {
  if (!run.agents.length) return
  const agentID = await choose(app, "Whose transcript?", run.agents.map((agent) => ({
    title: visible(agent.name), value: agent.id, description: agentWord(agent),
  })))
  const agent = run.agents.find((item) => item.id === agentID)
  if (!agent) return
  app.go({
    name: "read",
    doc: {
      runID: run.id,
      title: `Transcript · ${visible(agent.name)}`,
      tail: true,
      empty: restored(run) ? "Transcripts are not kept after a restart, so this one is gone." : undefined,
      load: () => createTranscript(app.ask, run.id, agent.id),
      changed: () => false,
      back: () => app.go({ name: "run", runID: run.id }),
    },
  })
}

async function pickOutput(app, reply) {
  const checks = checksWithOutput(reply.run)
  if (!checks.length) return
  const check = await choose(app, "Output of which check?", checks.map((item) => ({
    title: checkName(item), value: item.name, description: visible(item.state),
  })))
  if (check !== undefined) readDocument(app, "output", reply, check)
}

// The models a run can use. Nothing is chosen here: picking one says its variants.
async function showModels(app, moved) {
  const models = await readModels(app, moved)
  if (!models) return
  const id = await choose(app, "Factory models · chosen when a run starts", modelOptions(models), { search: true })
  const item = models.find((entry) => entry.id === id)
  if (!item) return
  const variants = await variantsFor(app, item)
  if (moved()) return
  const listed = variants.length ? `variants ${variants.map(visible).join(", ")}` : "no variants"
  app.say(`${item.label || item.model}: ${listed}. n starts a run and chooses.`)
}

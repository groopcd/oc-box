/** @jsxImportSource @opentui/solid */
// The Factory screens inside OpenCode: read only. Every change is still made in
// the host's line menu, which `m` opens. What they show and how it was read is
// in factory_tui_rules.mjs.
import { createEffect, createMemo, createSignal, ErrorBoundary, For, onCleanup, Show } from "solid-js"
import {
  agentWord, answers, capable, checksWithOutput, createChannel, createDocument, createTranscript,
  diffPages, errorText, headerText, modelList, noticeUp, notesText, outputPages, planText, questionsText,
  resultText, revisionKey, runLines, runRows, runTitle, track, unavailableText, variantsOf,
  visible, wrapRows,
} from "./factory_tui_rules.mjs"

const ROUTE = "oc-box.factory"
const POLL_MS = 1000

// Resolves to `undefined` where the plugin API cannot carry these screens.
export function install(context, { name, openMenu }) {
  if (!capable(context)) return
  const ask = createChannel(name)
  const [view, setView] = createSignal({ name: "runs" })
  const [selected, setSelected] = createSignal()
  let back = { type: "home" }
  let session
  const app = {
    context, ask, view, selected, setSelected,
    go: setView,
    menu: () => openMenu(session),
    leave: () => context.ui.router.navigate(back),
  }
  const unregister = context.ui.router.register({
    name: ROUTE,
    render: () => <Screens app={app} />,
  })
  return {
    // Whether the screens took the request; if not, the line menu opens as ever.
    async open(sessionID) {
      if (!(await answers(ask))) return false
      const route = context.ui.router.current()
      // The user went somewhere else while the channel was asked: stay there.
      if (route.type !== "session" || route.sessionID !== sessionID) return true
      back = { ...route }
      session = sessionID
      setView({ name: "runs" })
      context.ui.router.navigate({ type: "plugin", name: ROUTE })
      return true
    },
    close: unregister,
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
  const timer = setInterval(measure, 50)
  timer.unref?.()
  onCleanup(() => clearInterval(timer))
  return { size, ref: (value) => { element = value } }
}

function Screens(props) {
  const app = props.app
  const color = colors(app.context)
  const view = () => app.view()
  return (
    <box flexDirection="column" width="100%" height="100%" paddingLeft={1} paddingRight={1}>
      <ErrorBoundary fallback={() => <Broken app={app} color={color} />}>
        <Show when={view().name === "runs"}>
          <Runs app={app} color={color} />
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
  app.context.keymap.layer(() => ({
    commands: [
      { bind: "m", run: () => { app.menu() } },
      { bind: "escape,q", run: () => { app.leave() } },
    ],
  }))
  return <Line fg={props.color.error()}>Factory's data could not be shown. m menu · esc back</Line>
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
  const [note, setNote] = createSignal("")
  let asking = false
  let gone = false
  onCleanup(() => { gone = true })
  const models = async () => {
    if (asking) return
    asking = true
    setNote("Reading the model list…")
    try {
      await showModels(app, () => gone, setNote)
    } finally {
      asking = false
    }
  }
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
  app.context.keymap.layer(() => ({
    commands: [
      { bind: "up,k", run: () => { move(-1) } },
      { bind: "down,j", run: () => { move(1) } },
      { bind: "return", run: () => { const row = rows()[at()]; if (row) app.go({ name: "run", runID: row.id }) } },
      { bind: "o", run: () => { void models() } },
      { bind: "m", run: () => { app.menu() } },
      { bind: "escape,q", run: () => { app.leave() } },
    ],
  }))
  return (
    <box flexDirection="column" flexGrow={1}>
      <Line fg={color.base()}>
        <b>Factory</b>{snapshot() ? ` · ${headerText(snapshot())}` : ""}
      </Line>
      <Show when={snapshot() && unavailableText(snapshot())}>
        <Line fg={color.warn()}>{unavailableText(snapshot())}</Line>
      </Show>
      <Show when={error()}>
        <Line fg={color.error()}>{errorText(error())}</Line>
      </Show>
      <Show when={note()}>
        <Line fg={color.info()}>{note()}</Line>
      </Show>
      <box ref={body.ref} flexDirection="column" flexGrow={1} flexBasis={0} overflow="hidden" marginTop={1}>
        <Show when={snapshot() && !rows().length}>
          <Line fg={color.muted()}>No runs yet. Start one in the menu (m).</Line>
        </Show>
        <For each={lines().slice(first(), first() + body.size().height)}>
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
      <Line fg={color.muted()}>↑↓ select · enter open · o models · m menu (start, answer, apply) · esc back</Line>
    </box>
  )
}

function Run(props) {
  const { app, color, runID } = props
  const [reply, error] = live(app, "orch_run", { run_id: runID })
  const run = () => reply()?.run
  const body = measured()
  const [top, setTop] = createSignal(0)
  const rows = createMemo(() => (run() ? runLines(run()).flatMap((line) =>
    wrapRows(line.text, body.size().width).map((row) => ({ text: row.text, tone: line.tone }))) : []))
  const last = () => Math.max(0, rows().length - body.size().height)
  const start = () => Math.min(top(), last())
  const scroll = (by) => setTop(Math.max(0, Math.min(last(), start() + by)))

  const open = {
    p: () => readDocument(app, "plan", run()),
    r: () => readDocument(app, "result", run()),
    d: () => readDocument(app, "diff", run()),
    w: () => readDocument(app, "questions", run()),
    n: () => readDocument(app, "notes", run()),
    t: () => void pickTranscript(app, run()),
    o: () => void pickOutput(app, run()),
  }
  app.context.keymap.layer(() => ({
    commands: [
      { bind: "up,k", run: () => { scroll(-1) } },
      { bind: "down,j", run: () => { scroll(1) } },
      { bind: "pageup,b", run: () => { scroll(-Math.max(1, body.size().height - 1)) } },
      { bind: "pagedown,space", run: () => { scroll(Math.max(1, body.size().height - 1)) } },
      ...Object.entries(open).map(([bind, show]) => ({ bind, run: () => { if (run()) show() } })),
      { bind: "m", run: () => { app.menu() } },
      { bind: "escape,q", run: () => { app.go({ name: "runs" }) } },
    ],
  }))
  const keys = () => (run() ? [
    run().plan && "p plan",
    run().result && "r results",
    run().result?.files.length && "d changes",
    run().requests.length && "w waiting",
    run().agents.length && "t transcript",
    checksWithOutput(run()).length && "o output",
    run().notes.length && "n notes",
  ].filter(Boolean).join(" · ") : "")
  const hidden = () => rows().length - body.size().height - start()

  return (
    <box flexDirection="column" flexGrow={1}>
      <Line fg={color.base()}><b>{run() ? runTitle(run()) : visible(runID)}</b></Line>
      <Line fg={color.muted()}>{visible(runID)}{run() ? ` · ${visible(run().state.replaceAll("_", " "))}` : ""}</Line>
      <Show when={error()}>
        <Line fg={color.error()}>{errorText(error())}</Line>
      </Show>
      <box ref={body.ref} flexDirection="column" flexGrow={1} flexBasis={0} overflow="hidden" marginTop={1}>
        <For each={rows().slice(start(), start() + body.size().height)}>
          {(row) => (
            <box height={1} flexShrink={0}>
              <text wrapMode="none" fg={color[row.tone]()}>{row.text}</text>
            </box>
          )}
        </For>
      </box>
      <Line fg={color.muted()}>{keys()}</Line>
      <Line fg={color.muted()}>
        {hidden() > 0 ? `${hidden()} more rows (↓) · ` : ""}m menu (answer, approve, apply, stop) · esc runs
      </Line>
    </box>
  )
}

// One text about a run, as it stands now, in the pager. Nothing opens where the
// run has no such text.
function readDocument(app, kind, run, check) {
  const still = (text) => () => createDocument(async () => ({ ok: true, text, next: null }))
  const title = (heading) => `${heading} · ${runTitle(run)}`
  const document = {
    plan: () => run.plan && { title: title("Plan"), load: still(planText(run.plan)) },
    result: () => run.result && { title: title("Results"), load: still(resultText(run)) },
    diff: () => run.result?.files.length &&
      { title: title("Changes"), diff: true, load: () => diffPages(app.ask, run.id, run.result.head) },
    output: () => run.result && { title: `Output · ${visible(check)}`, load: () => outputPages(app.ask, run.id, check) },
    questions: () => run.requests.length &&
      { title: title("Waiting for you"), load: still(questionsText(run)) },
    notes: () => run.notes.length && { title: title("Notes"), load: still(notesText(run.notes)) },
  }[kind]()
  if (!document) return false
  const opened = revisionKey[kind](run)
  app.go({
    name: "read",
    doc: { ...document, kind, check, runID: run.id, changed: (now) => revisionKey[kind](now) !== opened },
  })
  return true
}

// A pager over one text, loaded page by page as it is read. It counts the rows
// that were on screen; only when all were does it say so.
function Reader(props) {
  const { app, color, doc } = props
  const source = doc.load()
  const body = measured()
  const [text, setText] = createSignal("")
  const [more, setMore] = createSignal(true)
  const [error, setError] = createSignal("")
  const [top, setTop] = createSignal(0)
  const [seen, setSeen] = createSignal()
  const [latest, setLatest] = createSignal()
  const [notice, setNotice] = createSignal(false)
  const stale = () => latest() !== undefined && doc.changed(latest())
  // No text, no rows: an empty screen must not count as the first row.
  const rows = createMemo(() => (text() ? wrapRows(text(), body.size().width, { diff: doc.diff }) : []))
  const height = () => body.size().height
  const last = () => Math.max(0, rows().length - height())
  const read = () => Math.min(seen()?.high ?? 0, rows().length)
  const complete = () => !more() && text() !== "" && height() > 0 && read() >= rows().length

  const load = async () => {
    const failed = await source.load()
    setError(failed ?? "")
    setText(source.text())
    setMore(source.more())
  }
  let asked = 0
  let busy = false
  const timer = setInterval(async () => {
    const now = Date.now()
    setNotice(noticeUp(now))
    setSeen(track(seen(), {
      top: top(), width: body.size().width, height: height(), total: rows().length, now,
      // Nothing counts while a dialog or a notice covers the text.
      covered: app.context.keymap.mode.current() !== "base" || notice(),
    }))
    // The next page is asked for as its place comes near; a text that is still
    // being written is asked again now and then.
    const near = top() + 2 * height() >= rows().length
    if (busy || !(more() || doc.tail) || !near || now - asked < (error() || !more() ? POLL_MS : 0)) return
    busy = true
    asked = now
    try {
      await load()
    } finally {
      busy = false
    }
  }, 50)
  timer.unref?.()
  onCleanup(() => clearInterval(timer))
  poll(async () => {
    const reply = await app.ask("orch_run", { run_id: doc.runID })
    if (reply.ok) setLatest(reply.data.run)
  })

  const scroll = (to) => setTop(Math.max(0, Math.min(last(), to)))
  const page = () => Math.max(1, height() - 1)
  const back = () => app.go({ name: "run", runID: doc.runID })
  app.context.keymap.layer(() => ({
    commands: [
      { bind: "up,k", run: () => { scroll(top() - 1) } },
      { bind: "down,j", run: () => { scroll(top() + 1) } },
      { bind: "pageup,b", run: () => { scroll(top() - page()) } },
      { bind: "pagedown,space", run: () => { scroll(top() + page()) } },
      { bind: "home", run: () => { scroll(0) } },
      { bind: "end", run: () => { scroll(last()) } },
      // Built again from the newest data; what was read of the old text is gone.
      { bind: "r", run: () => { if (stale() && !readDocument(app, doc.kind, latest(), doc.check)) back() } },
      { bind: "m", run: () => { app.menu() } },
      { bind: "escape,q", run: () => { back() } },
    ],
  }))
  const status = () => {
    if (stale()) return { text: "This has changed since you opened it. r reads the new one.", tone: color.warn() }
    if (error()) return { text: errorText(error()), tone: color.error() }
    if (!more() && !text()) return { text: doc.tail ? "Nothing yet." : "There is nothing to show.", tone: color.muted() }
    if (complete()) return { text: doc.tail ? "All of it so far has been on screen." : "All of it has been on screen.", tone: color.good() }
    const count = `${read()} of ${rows().length}${more() ? "+" : ""} rows seen`
    if (notice()) return { text: `${count} · none count under the notice`, tone: color.warn() }
    return { text: count, tone: color.muted() }
  }
  const rowColor = (kind) => kind === "add" ? color.good() : kind === "del" ? color.error()
    : kind === "meta" ? color.info() : color.base()

  return (
    <box flexDirection="column" flexGrow={1}>
      <Line fg={color.base()}><b>{doc.title}</b></Line>
      <box ref={body.ref} flexDirection="column" flexGrow={1} flexBasis={0} overflow="hidden">
        <For each={rows().slice(top(), top() + height())}>
          {(row) => (
            <box height={1} flexShrink={0}>
              <text wrapMode="none" fg={rowColor(row.kind)}>{row.text}</text>
            </box>
          )}
        </For>
      </box>
      <Line fg={status().tone}>{status().text}</Line>
      <Line fg={color.muted()}>
        rows {Math.min(top() + 1, rows().length)}–{Math.min(top() + height(), rows().length)} of {rows().length}{more() ? "+" : ""} · ↑↓ space b · m menu · esc back
      </Line>
    </box>
  )
}

async function choose(app, title, options) {
  const picked = app.context.ui.dialog.select({ title, options })
  app.context.ui.dialog.set({ size: "large" })
  return picked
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
      load: () => createTranscript(app.ask, run.id, agent.id),
      changed: () => false,
    },
  })
}

async function pickOutput(app, run) {
  const checks = checksWithOutput(run)
  if (!checks.length) return
  const check = await choose(app, "Output of which check?", checks.map((item) => ({
    title: visible(item.name), value: item.name, description: visible(item.state),
  })))
  if (check !== undefined) readDocument(app, "output", run, check)
}

// The models a run can use, and then one model's variants. Nothing is chosen.
// The first list can take a while; it is dropped once the user has moved on.
async function showModels(app, moved, note) {
  let reply = await app.ask("orch_models")
  for (let attempt = 0; !moved() && reply.ok && reply.data.state === "loading" && attempt < 60; attempt++) {
    await new Promise((resolve) => setTimeout(resolve, POLL_MS))
    reply = await app.ask("orch_models")
  }
  if (moved()) return
  if (!reply.ok || reply.data.state !== "ready") return note("The model list could not be read.")
  note("")
  const models = modelList(reply.data.models)
  const picking = app.context.ui.dialog.select({
    title: "Factory models",
    placeholder: "Search models",
    options: models.map((item) => ({
      title: item.label || item.model, value: item.id,
      description: item.supported ? item.model : `${item.model} · not usable`,
    })),
    search: (query, options) => {
      const words = query.toLowerCase().split(/\s+/).filter(Boolean)
      return options.filter((option) =>
        words.every((word) => `${option.title} ${option.description}`.toLowerCase().includes(word)))
    },
  })
  app.context.ui.dialog.set({ size: "large" })
  const picked = await picking
  const model = models.find((item) => item.id === picked)
  if (!model) return
  // A long list leaves variants out: they are asked for per model.
  const own = await app.ask("orch_models", { model: model.id })
  if (moved()) return
  const variants = own.ok ? variantsOf(own.data.models, model.id) : model.variants
  await choose(app, `Variants of ${model.label || model.model}`,
    [{ title: "Model default", value: "" }, ...variants.map((value) => ({ title: visible(value), value }))])
}

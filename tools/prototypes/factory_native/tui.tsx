/** @jsxImportSource @opentui/solid */
// PROTOTYPE (phase 1): the Factory screens as one OpenCode plugin route, on fake
// data. It is not shipped and talks to no host. See docs/plans/factory-native-ui.md.
import { Plugin } from "@opencode/plugin/tui"
import { createMemo, createSignal, For, onCleanup, Show } from "solid-js"
import { createFake, MODELS } from "./fake.mjs"
import { armed, ARM_MS, bindingKey, cover, DWELL_MS, visible, wrapRows } from "./rules.mjs"

const GROUPS = [["needs_you", "Needs you"], ["working", "Working"], ["done", "Done"], ["failed", "Failed"]]
const STAGES = { plan: "Plan", build: "Build", combine: "Combine", verify: "Verify", apply: "Apply" }
const MARKS = { done: " ✓", active: " ●", failed: " ✗", waiting: "" }

export default Plugin.define({
  id: "oc-box.factory.prototype",
  setup(context) {
    const [version, setVersion] = createSignal(0)
    const fake = createFake(() => setVersion((value) => value + 1))
    const [view, setView] = createSignal({ name: "list" })
    const [selected, setSelected] = createSignal(0)
    const draft = { goal: "" }
    let back = { type: "home" }

    const open = () => {
      const route = context.ui.router.current()
      if (route.type === "plugin") return
      back = { ...route }
      context.ui.router.navigate({ type: "plugin", name: "factory" })
    }
    const leave = () => context.ui.router.navigate(back)

    const unregister = context.ui.router.register({
      name: "factory",
      render: () => (
        <Factory context={context} fake={fake} version={version} view={view} setView={setView}
          selected={selected} setSelected={setSelected} draft={draft} leave={leave} />
      ),
    })
    context.keymap.layer(() => ({
      mode: "global",
      commands: [{
        id: "oc-box.factory.prototype.open", title: "Open Factory (prototype)", group: "Factory",
        palette: true, slash: { name: "factory" }, run: open,
      }],
    }))
    return () => {
      unregister()
      fake.stop()
    }
  },
})

function colors(context) {
  const text = () => context.theme?.text
  return {
    base: () => text()?.base,
    muted: () => text()?.muted ?? text()?.base,
    warn: () => text()?.feedback?.warning?.base ?? text()?.base,
    error: () => text()?.feedback?.error?.base ?? text()?.base,
    good: () => text()?.feedback?.success?.base ?? text()?.base,
    info: () => text()?.feedback?.info?.base ?? text()?.base,
  }
}

// One terminal row, cut with an ellipsis: chrome must never wrap and push text out.
function Line(props) {
  return (
    <box height={1} flexShrink={0}>
      <text wrapMode="none" truncate fg={props.fg}>{props.children}</text>
    </box>
  )
}

function Factory(props) {
  const { context, fake } = props
  const color = colors(context)
  const snapshot = createMemo(() => { props.version(); return structuredClone(fake.snapshot()) })
  const rows = createMemo(() => GROUPS.flatMap(([group]) => snapshot().runs.filter((run) => run.group === group)))
  const current = createMemo(() => {
    props.version()
    const view = props.view()
    return view.runID ? structuredClone(fake.run(view.runID)) : undefined
  })
  const name = () => props.view().name
  const go = (next) => props.setView(next)
  const toRun = (runID) => go({ name: "run", runID })
  const notify = (message, variant = "info") => context.ui.toast.show({ message, variant })

  // dialog.confirm is never used here: it preselects "confirm", so one stray
  // Enter would approve. A select starts on its first, harmless option.
  async function newGoal(goal) {
    const picking = context.ui.dialog.select({
      title: "Model for this run",
      placeholder: "Search models",
      options: MODELS.map((item) => ({
        title: item.label, value: item.model, description: item.model,
      })),
      search: (query, options) => {
        const words = query.toLowerCase().split(/\s+/).filter(Boolean)
        return options.filter((option) =>
          words.every((word) => `${option.title} ${option.value}`.toLowerCase().includes(word)))
      },
    })
    context.ui.dialog.set({ size: "large" })
    const model = await picking
    if (model === undefined) return
    const item = MODELS.find((entry) => entry.model === model)
    let chosen = model
    if (item.variants.length) {
      const variant = await context.ui.dialog.select({
        title: `Variant of ${item.label}`,
        current: "",
        options: [{ title: "Model default", value: "" }, ...item.variants.map((value) => ({ title: value, value }))],
      })
      if (variant === undefined) return
      if (variant) chosen = `${model}#${variant}`
    }
    const permissions = await context.ui.dialog.select({
      title: "Agent permissions",
      current: "ask",
      options: [
        { title: "Ask each time", value: "ask", description: "Every risky step waits for you" },
        { title: "Auto", value: "auto", description: "Network still asks" },
      ],
    })
    if (permissions === undefined) return
    go({ name: "start", goal, model: chosen, permissions })
  }

  async function discard(run) {
    const choice = await context.ui.dialog.select({
      title: `Discard "${visible(run.title, { prose: true })}"?`,
      options: [
        { title: "Keep it", value: "keep" },
        { title: "Discard", value: "discard", description: "Deletes its changes. Cannot be undone." },
      ],
    })
    if (choice !== "discard") return
    fake.discard(run.id)
    go({ name: "list" })
  }

  // Route keys. They are in the "base" input mode, so dialogs switch them off.
  context.keymap.layer(() => {
    const view = name()
    const command = (bind, run) => ({ bind, run: () => { run() } })
    if (view === "list") {
      return { commands: [
        command("up,k", () => props.setSelected((value) => Math.max(0, value - 1))),
        command("down,j", () => props.setSelected((value) => Math.min(rows().length - 1, value + 1))),
        command("return", () => { const run = rows()[props.selected()]; if (run) toRun(run.id) }),
        command("n", () => go({ name: "goal" })),
        command("escape,q", props.leave),
      ] }
    }
    if (view === "run") {
      return { commands: [
        command("p", () => current().plan && go({ name: "plan", runID: current().id })),
        command("a", () => current().requests.length && go({ name: "request", runID: current().id, requestID: current().requests[0].id })),
        command("d", () => current().result && go({ name: "review", runID: current().id })),
        command("x", () => void discard(current())),
        command("escape,q", () => go({ name: "list" })),
      ] }
    }
    if (view === "goal") return { commands: [command("escape", () => go({ name: "list" }))] }
    return { commands: [] }
  })

  return (
    <box flexDirection="column" width="100%" height="100%" paddingLeft={1} paddingRight={1}>
      <Show when={name() === "list"}>
        <RunList color={color} snapshot={snapshot} rows={rows} selected={props.selected} context={context} />
      </Show>
      <Show when={name() === "run" && current()}>
        <RunView color={color} run={current} context={context} />
      </Show>
      <Show when={name() === "goal"}>
        <GoalEditor color={color} context={context} draft={props.draft} submit={newGoal} />
      </Show>
      <Show when={name() === "start" ? props.view() : false} keyed>
        {(view) => (
          <Reader context={context} color={color} title="Start this run?"
            doc={{
              key: "start",
              text: `Model: ${view.model}\nPermissions: ${view.permissions}\nStarts from: HEAD (uncommitted changes are not seen)\n\nGoal:\n${view.goal}`,
              prose: true,
            }}
            stale={() => false}
            actions={[{ key: "s", label: "start", run: () => {
              const id = fake.start({ ...view, approval: "ask" })
              props.draft.goal = ""
              toRun(id)
            } }]}
            close={() => go({ name: "goal" })} />
        )}
      </Show>
      <Show when={name() === "plan" ? props.view().runID : false} keyed>
        {() => <PlanReader context={context} color={color} run={current} fake={fake} done={toRun} />}
      </Show>
      <Show when={name() === "request" ? props.view().requestID : false} keyed>
        {(id) => <RequestReader context={context} color={color} run={current} requestID={id} fake={fake} done={toRun} />}
      </Show>
      <Show when={name() === "review" ? props.view().runID : false} keyed>
        {() => <ReviewReader context={context} color={color} run={current} fake={fake} done={toRun} notify={notify} />}
      </Show>
    </box>
  )
}

function RunList(props) {
  const { color } = props
  const grouped = () => GROUPS.map(([group, heading]) => ({
    heading, rows: props.snapshot().runs.filter((run) => run.group === group),
  })).filter((section) => section.rows.length)
  return (
    <box flexDirection="column" flexGrow={1}>
      <Line fg={color.base()}>
        <b>Factory</b> · {props.snapshot().attention} need you · {props.snapshot().slots.used}/{props.snapshot().slots.total} agent slots · FAKE DATA
      </Line>
      <box flexDirection="column" flexGrow={1} flexBasis={0} overflow="hidden">
        <For each={grouped()}>
          {(section) => (
            <box flexDirection="column" flexShrink={0} marginTop={1}>
              <Line fg={color.muted()}>{section.heading}</Line>
              <For each={section.rows}>
                {(run) => {
                  const active = () => props.rows()[props.selected()]?.id === run.id
                  return (
                    <Line fg={active() ? color.info() : color.base()}>
                      {active() ? "❯ " : "  "}{visible(run.title, { prose: true })}
                      <span style={{ fg: color.muted() }}> · {run.state.replaceAll("_", " ")}{run.requests.length ? ` · ${run.requests.length} question` : ""}</span>
                    </Line>
                  )
                }}
              </For>
            </box>
          )}
        </For>
      </box>
      <Line fg={color.muted()}>↑↓ select · enter open · n new goal · esc back to the session</Line>
    </box>
  )
}

function RunView(props) {
  const { color } = props
  const run = () => props.run()
  const tone = (state) => state === "asking" ? color.warn() : state === "done" ? color.good()
    : state === "failed" ? color.error() : color.info()
  const keys = () => [
    run().plan && "p plan",
    run().requests.length && "a answer",
    run().result && "d review changes",
    "x discard",
    "esc runs",
  ].filter(Boolean).join(" · ")
  return (
    <box flexDirection="column" flexGrow={1}>
      <Line fg={color.base()}><b>{visible(run().title, { prose: true })}</b></Line>
      <Line fg={color.muted()}>
        {run().id} · {run().state.replaceAll("_", " ")} · {run().stages.map((s) => `${STAGES[s.id]}${MARKS[s.state]}`).join(" → ")}
      </Line>
      <box flexDirection="column" flexGrow={1} flexBasis={0} overflow="hidden" marginTop={1}>
        <Line fg={color.muted()}>Agents</Line>
        <For each={run().agents}>
          {(item) => (
            <box flexDirection="row" height={1} flexShrink={0} gap={1}>
              <box width={10} flexShrink={0}><text wrapMode="none" truncate fg={color.base()}>{visible(item.name)}</text></box>
              <box width={9} flexShrink={0}><text wrapMode="none" fg={tone(item.state)}>{item.state}</text></box>
              <box flexGrow={1} flexBasis={0}><text wrapMode="none" truncate fg={color.muted()}>{visible(item.latest, { prose: true })}</text></box>
            </box>
          )}
        </For>
        <Show when={run().state === "awaiting_plan"}>
          <box marginTop={1}><text fg={color.warn()}>The plan waits for you. Press p to read it; agents have not started.</text></box>
        </Show>
        <Show when={run().requests.length}>
          <box marginTop={1}><text fg={color.warn()}>? {run().requests[0].agent_id} asks for {run().requests[0].action}. Press a to read and answer.</text></box>
        </Show>
        <Show when={run().result}>
          <box marginTop={1} flexDirection="column">
            <Line fg={color.base()}>{run().result.files_total} files · {run().result.flags.length} flagged · checks {run().result.checks.map((c) => `${c.name} ${c.state}`).join(", ")}</Line>
            <Line fg={color.warn()}>Your checkout is unchanged until you apply. Press d.</Line>
          </box>
        </Show>
      </box>
      <Line fg={color.muted()}>{keys()}</Line>
    </box>
  )
}

function GoalEditor(props) {
  const { color, context, draft } = props
  let input
  const submit = () => {
    const goal = (input?.plainText ?? "").trim()
    if (!goal) return context.ui.toast.show({ message: "Write the goal first.", variant: "warning" })
    draft.goal = goal
    void props.submit(goal)
  }
  // No bare-letter keys on this view: a key layer takes them before the textarea.
  context.keymap.layer(() => ({ priority: 10, commands: [
    { bind: "ctrl+s", run: () => { submit() } },
    { bind: "return", run: () => { input?.newLine() } },
  ] }))
  const keep = setInterval(() => { if (input) draft.goal = input.plainText }, 200)
  onCleanup(() => clearInterval(keep))
  return (
    <box flexDirection="column" flexGrow={1}>
      <Line fg={color.base()}><b>New goal</b></Line>
      <Line fg={color.muted()}>What should the agents do? Several lines and paste are fine.</Line>
      <box border borderColor={color.muted()} flexGrow={1} flexBasis={0} marginTop={1}>
        <textarea ref={(element) => { input = element; setTimeout(() => element.focus(), 0) }}
          initialValue={draft.goal} textColor={color.base()} width="100%" height="100%"
          placeholder="Add a --json flag to the status command, with tests and documentation." />
      </box>
      <Line fg={color.muted()}>ctrl+s choose model and variant · esc back</Line>
    </box>
  )
}

// A full-screen reader that knows which rows were on screen. Its actions work
// only after every row was, a delay passed, and the thing has not changed since.
function Reader(props) {
  const { context, color } = props
  let body
  const [size, setSize] = createSignal({ width: 0, height: 0 })
  const [top, setTop] = createSignal(0)
  const [high, setHigh] = createSignal(0)
  const [seenAt, setSeenAt] = createSignal(null)
  const [now, setNow] = createSignal(Date.now())
  let moved = Date.now()
  let layout = ""
  const rows = createMemo(() =>
    wrapRows(props.doc.text, size().width, { diff: props.doc.diff, prose: props.doc.prose }))
  const last = () => Math.max(0, rows().length - size().height)
  const complete = () => size().height > 0 && high() >= rows().length
  const ready = () => complete() && armed(seenAt(), now()) && !props.stale()

  const measure = setInterval(() => {
    const time = Date.now()
    setNow(time)
    if (!body) return
    const next = { width: body.width, height: body.height }
    if (`${next.width}x${next.height}` !== layout) {
      // A resize re-wraps the text, so what was seen counts no longer.
      layout = `${next.width}x${next.height}`
      moved = time
      setSize(next)
      setTop(0)
      setHigh(0)
      setSeenAt(null)
      return
    }
    // Nothing counts while a dialog covers the page or before it has stayed up.
    if (context.keymap.mode.current() !== "base" || time - moved < DWELL_MS) return
    const seen = cover(high(), top(), next.height, rows().length)
    setHigh(seen)
    if (next.height > 0 && seen >= rows().length && seenAt() === null) setSeenAt(time)
  }, 50)
  onCleanup(() => clearInterval(measure))

  const scroll = (to) => {
    const next = Math.max(0, Math.min(last(), to))
    if (next === top()) return
    moved = Date.now()
    setTop(next)
  }
  const page = () => Math.max(1, size().height - 1)
  context.keymap.layer(() => ({
    commands: [
      { bind: "up,k", run: () => { scroll(top() - 1) } },
      { bind: "down,j", run: () => { scroll(top() + 1) } },
      { bind: "pageup,b", run: () => { scroll(top() - page()) } },
      { bind: "pagedown,space", run: () => { scroll(top() + page()) } },
      { bind: "home", run: () => { scroll(0) } },
      { bind: "end", run: () => { scroll(last()) } },
      { bind: "escape,q", run: () => { props.close() } },
      ...props.actions.map((action) => ({
        bind: action.key,
        run: () => { if (ready() || (action.anytime && !props.stale())) void action.run() },
      })),
    ],
  }))

  const gate = () => {
    if (props.stale()) return { text: "This changed since you opened it. Go back and read it again.", tone: color.error() }
    if (!complete()) return { text: `Read to the end to unlock: ${high()}/${rows().length} rows seen`, tone: color.warn() }
    const wait = ARM_MS - (now() - (seenAt() ?? now()))
    if (wait > 0) return { text: `Unlocking in ${(wait / 1000).toFixed(1)}s`, tone: color.warn() }
    return { text: props.actions.map((a) => `${a.key} ${a.label}`).join(" · "), tone: color.good() }
  }
  const rowColor = (kind) => kind === "add" ? color.good() : kind === "del" ? color.error()
    : kind === "meta" ? color.info() : color.base()

  return (
    <box flexDirection="column" flexGrow={1}>
      <Line fg={color.base()}><b>{props.title}</b></Line>
      <box ref={(element) => { body = element }} flexDirection="column" flexGrow={1} flexBasis={0} overflow="hidden">
        <For each={rows().slice(top(), top() + size().height)}>
          {(row) => (
            <box height={1} flexShrink={0}>
              <text wrapMode="none" fg={rowColor(row.kind)}>{row.text}</text>
            </box>
          )}
        </For>
      </box>
      <Line fg={gate().tone}>{gate().text}</Line>
      <Line fg={color.muted()}>
        rows {Math.min(top() + 1, rows().length)}–{Math.min(top() + size().height, rows().length)} of {rows().length} · ↑↓ space b · esc back
        {props.actions.filter((a) => a.anytime).map((a) => ` · ${a.key} ${a.label}`).join("")}
      </Line>
    </box>
  )
}

const argv = (list) => list.map((arg) => (/^[\w@%+=:,./-]+$/.test(arg) ? arg : `'${arg}'`)).join(" ")

function planText(plan) {
  return [
    plan.summary,
    ...plan.tasks.flatMap((task) => ["", `Task ${task.id} · ${task.name}`, task.goal, `Files: ${task.paths.join(", ")}`]),
    "", "Installs first (in the sandbox):", ...plan.prepare.map((command) => `  ${argv(command)}`),
    "", "Checks run on the combined changes:", ...plan.checks.map((check) => `  ${check.name}: ${argv(check.argv)}`),
  ].join("\n")
}

function PlanReader(props) {
  const opened = props.run()
  const key = bindingKey("plan", opened)
  props.fake.opened(opened.id)
  return (
    <Reader context={props.context} color={props.color} title={`Plan · ${visible(opened.title, { prose: true })}`}
      doc={{ key, text: planText(opened.plan), prose: true }}
      stale={() => bindingKey("plan", props.run()) !== key}
      actions={opened.state === "awaiting_plan"
        ? [{ key: "a", label: "approve and start the agents", run: () => {
          props.fake.approve(opened.id, opened.plan.revision)
          props.done(opened.id)
        } }]
        : []}
      close={() => props.done(opened.id)} />
  )
}

function RequestReader(props) {
  const opened = props.run()
  const request = opened.requests.find((item) => item.id === props.requestID)
  const answer = (value) => {
    props.fake.answer(opened.id, request.id, value)
    props.done(opened.id)
  }
  const deny = async () => {
    const reply = await props.context.ui.dialog.prompt({
      title: "Deny with a reply", placeholder: "Optional: tell the agent what to do instead",
    })
    if (reply !== undefined) answer("deny")
  }
  const text = [
    `Agent ${request.agent_id} asks to use: ${request.action}`, "",
    ...request.resources.map((item) => `  ${item}`), "",
    "\"Allow for this run\" also allows, without asking again:",
    ...request.patterns.map((item) => `  ${item}`),
  ].join("\n")
  return (
    <Reader context={props.context} color={props.color} title="Permission request" doc={{ key: request.id, text }}
      stale={() => !props.run().requests.some((item) => item.id === request.id)}
      actions={[
        { key: "o", label: "allow once", run: () => answer("once") },
        { key: "shift+r", label: "allow for run", run: () => answer("run") },
        { key: "d", label: "deny", run: deny, anytime: true },
      ]}
      close={() => props.done(opened.id)} />
  )
}

function ReviewReader(props) {
  const opened = props.run()
  const key = bindingKey("result", opened)
  const result = opened.result
  const text = [
    `Result ${result.head.slice(0, 12)} · ${result.files_total} files`,
    ...result.files.map((file) => `  ${file.status} ${file.path}  +${file.added} -${file.removed}`),
    "", `Flagged files (they can run code on your machine later): ${result.flags.length}`,
    ...result.flags.map((flag) => `  ! ${flag.path} (${flag.category})`),
    "", ...result.checks.map((check) => `Check ${check.name}: ${check.state}`),
    ...result.reviews.map((review) => `Review by ${review.agent_id}: ${review.decision}. ${review.notes}`),
    "", props.fake.diff(opened.id),
  ].join("\n")
  return (
    <Reader context={props.context} color={props.color} title={`Review · ${visible(opened.title, { prose: true })}`}
      doc={{ key, text, diff: true }}
      stale={() => bindingKey("result", props.run()) !== key}
      actions={[{ key: "y", label: result.flags.length ? "apply, including the flagged files" : "apply", run: async () => {
        const typed = await props.context.ui.dialog.prompt({
          title: "Type yes to apply",
          description: `${result.files_total} files from result ${result.head.slice(0, 12)} become uncommitted changes in your checkout.`,
        })
        // Checked again: the result may have changed while the dialog was open.
        if (typed !== "yes" || bindingKey("result", props.run()) !== key) return
        if (!props.fake.apply(opened.id, result.head)) return
        props.notify("Prototype: the host confirmation would appear now.", "info")
        props.done(opened.id)
      } }]}
      close={() => props.done(opened.id)} />
  )
}

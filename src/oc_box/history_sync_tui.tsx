import type { Context } from "@opencode/plugin/tui/context"
import { createSignal, ErrorBoundary, onCleanup, Show } from "solid-js"
import {
  collapsedSummary,
  formatSidebarStatus,
  progressBar,
  readStatus,
} from "./history_sync_status.mjs"
import { sidebarOpenState } from "./ui_state_memory.js"

const POLL_INTERVAL_MS = 2000

type SidebarView = ReturnType<typeof formatSidebarStatus>

function sameView(left: SidebarView, right: SidebarView) {
  if (left === right) return true
  if (!left || !right) return false
  return (
    left.icon === right.icon &&
    left.label === right.label &&
    left.detail === right.detail &&
    left.tone === right.tone &&
    left.percent === right.percent
  )
}

function toneColor(theme: Context["theme"] | undefined, tone: string) {
  const base = theme?.text?.base
  const muted = theme?.text?.muted ?? base
  const feedback = theme?.text?.feedback
  if (tone === "success") return feedback?.success?.base ?? base
  if (tone === "info") return feedback?.info?.base ?? base
  if (tone === "warning") return feedback?.warning?.base ?? base
  if (tone === "error") return feedback?.error?.base ?? base
  return muted
}

function HistorySyncSection(props: {
  context: Context
  read: () => ReturnType<typeof readStatus>
}) {
  const load = () => {
    try {
      return formatSidebarStatus(props.read())
    } catch {
      return null
    }
  }
  const [open, toggleOpen] = sidebarOpenState(props.context, "history-sync-view", createSignal)
  const [view, setView] = createSignal<SidebarView>(load(), { equals: sameView })
  const timer = setInterval(() => {
    setView(load())
  }, POLL_INTERVAL_MS)
  timer.unref?.()
  onCleanup(() => {
    clearInterval(timer)
  })
  return (
    <Show when={view()}>
      {(item) => {
        const bar = () => {
          const pct = item().percent
          return typeof pct === "number" && pct >= 0 && pct <= 100
            ? progressBar(pct)
            : ""
        }
        const summary = () => collapsedSummary(item())
        return (
          <box>
            <box
              flexDirection="row"
              gap={1}
              onMouseDown={toggleOpen}
            >
              <text fg={props.context.theme?.text?.base}>
                {open() ? "▼" : "▶"}
              </text>
              <text fg={props.context.theme?.text?.base}>
                <b>History sync</b>
                <Show when={!open() && summary()}>
                  <span
                    style={{
                      fg: item().tone === "warning"
                        ? toneColor(props.context.theme, "warning")
                        : props.context.theme?.text?.muted ?? props.context.theme?.text?.base,
                    }}
                  >
                    {" "}({summary()})
                  </span>
                </Show>
              </text>
            </box>
            <Show when={open()}>
              <text fg={toneColor(props.context.theme, item().tone)} wrapMode="word">
                {item().icon} {item().label}{item().detail ? ` · ${item().detail}` : ""}
              </text>
              <Show when={bar()}>
                {(text) => (
                  <text fg={toneColor(props.context.theme, item().tone)}>
                    {text()} {item().percent}%
                  </text>
                )}
              </Show>
            </Show>
          </box>
        )
      }}
    </Show>
  )
}

export function install(
  context: Context,
  read: () => ReturnType<typeof readStatus> = readStatus,
) {
  if (typeof context?.ui?.slot !== "function") {
    throw new Error("Sidebar slot unavailable")
  }
  return context.ui.slot({
    append: "sidebar.content",
    render: () => (
      <ErrorBoundary fallback={null}>
        <HistorySyncSection context={context} read={read} />
      </ErrorBoundary>
    ),
  })
}

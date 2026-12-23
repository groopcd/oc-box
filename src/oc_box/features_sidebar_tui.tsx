import type { Context } from "@opencode/plugin/tui/context"
import { createSignal, ErrorBoundary, For, onCleanup, Show } from "solid-js"
import {
  buildFeatureRows,
  collapsedSummary,
  parseFeaturesEnv,
} from "./features_sidebar_state.mjs"
import { sidebarOpenState } from "./ui_state_memory.js"

type RuntimeOverrides = Record<string, string>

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

function FeaturesSidebarSection(props: {
  context: Context
  snapshot: NonNullable<ReturnType<typeof parseFeaturesEnv>>
  getRuntime: () => RuntimeOverrides
  subscribeRuntime?: (listener: (next: RuntimeOverrides) => void) => () => void
}) {
  const [open, toggleOpen] = sidebarOpenState(props.context, "features-view", createSignal)
  const [overrides, setOverrides] = createSignal<RuntimeOverrides>({
    ...props.getRuntime(),
  })
  const unsubscribe = props.subscribeRuntime?.((next) => {
    setOverrides({ ...next })
  })
  onCleanup(() => {
    unsubscribe?.()
  })
  const rows = () => buildFeatureRows(props.snapshot, overrides())
  const summary = () => collapsedSummary(rows())
  return (
    <Show when={rows().length > 0}>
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
            <b>
              {props.snapshot.version
                ? `oc-box ${props.snapshot.version}`
                : "oc-box"}
            </b>
            <Show when={!open() && summary()}>
              <span
                style={{
                  fg:
                    props.context.theme?.text?.muted ??
                    props.context.theme?.text?.base,
                }}
              >
                {" "}
                ({summary()})
              </span>
            </Show>
          </text>
        </box>
        <Show when={open()}>
          <For each={rows()}>
            {(row) => (
              <box flexDirection="row" gap={1} minWidth={0}>
                <text
                  flexShrink={0}
                  fg={toneColor(props.context.theme, row.iconTone)}
                >
                  {row.icon}
                </text>
                <text
                  flexGrow={1}
                  flexShrink={1}
                  minWidth={0}
                  wrapMode="none"
                  truncate={true}
                  fg={props.context.theme?.text?.base}
                >
                  <b>{row.label}</b>
                </text>
                <text
                  flexShrink={0}
                  wrapMode="none"
                  fg={toneColor(props.context.theme, row.statusTone)}
                >
                  {row.statusText}
                </text>
              </box>
            )}
          </For>
        </Show>
      </box>
    </Show>
  )
}

export function install(
  context: Context,
  options: {
    raw?: string
    envFlags?: {
      filePreviewRoots?: boolean
      activityTimeline?: boolean
      inlineTimestamps?: boolean
    }
    getRuntime?: () => RuntimeOverrides
    subscribeRuntime?: (listener: (next: RuntimeOverrides) => void) => () => void
  } = {},
) {
  if (typeof context?.ui?.slot !== "function") {
    throw new Error("Sidebar slot unavailable")
  }
  const envFlags = options.envFlags ?? {
    filePreviewRoots: Boolean(process.env.OC_BOX_FILE_PREVIEW_ROOTS),
    activityTimeline: process.env.OC_BOX_ACTIVITY_TIMELINE === "1",
    inlineTimestamps: process.env.OC_BOX_INLINE_TIMESTAMPS === "1",
  }
  const snapshot = parseFeaturesEnv(
    options.raw ?? process.env.OC_BOX_FEATURES_SIDEBAR,
    envFlags,
  )
  if (!snapshot) return undefined
  const getRuntime = options.getRuntime ?? (() => ({}))
  return context.ui.slot({
    append: "sidebar.content",
    render: () => (
      <ErrorBoundary fallback={null}>
        <FeaturesSidebarSection
          context={context}
          snapshot={snapshot}
          getRuntime={getRuntime}
          subscribeRuntime={options.subscribeRuntime}
        />
      </ErrorBoundary>
    ),
  })
}

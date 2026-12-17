import type { Context } from "@opencode/plugin/tui/context"
import { createEffect, createMemo, ErrorBoundary, Index, Show } from "solid-js"
import { activityEvents, localTimestamp, MAX_EVENTS } from "./activity_timeline_events.mjs"

const COMMAND = "oc-box.activity-timeline"

function ActivityDialog(props: { context: Context; sessionID: string; close: () => void }) {
  const { context } = props
  createEffect(() => {
    const route = context.ui.router.current()
    if (route.type !== "session" || route.sessionID !== props.sessionID) props.close()
  })
  const events = createMemo(() => activityEvents(context.data.session.message.list(props.sessionID) ?? []))
  const maxHeight = Math.min(20, Math.max(1, (context.renderer?.height ?? 28) - 8))
  return (
    <box flexDirection="column" gap={1} paddingLeft={1} paddingRight={1}>
      <text fg={context.theme.text.base}>Activity timeline</text>
      <text fg={context.theme.text.muted} wrapMode="word">
        Loaded transcript · newest first · up to {MAX_EVENTS} events · Esc closes
      </text>
      <Show when={events().length > 0} fallback={<text fg={context.theme.text.muted}>No recorded activity.</text>}>
        <scrollbox height={Math.min(maxHeight, events().length * 3)} focused>
          <Index each={events()}>
            {(event) => (
              <box flexDirection="column" flexShrink={0} marginBottom={1}>
                <text fg={context.theme.text.muted}>{localTimestamp(event().time)}</text>
                <text fg={context.theme.text.base} wrapMode="word">{event().label}</text>
              </box>
            )}
          </Index>
        </scrollbox>
      </Show>
    </box>
  )
}

export function install(context: Context, unavailable: () => void) {
  const dialog = context.ui?.dialog
  if (
    typeof dialog?.show !== "function" ||
    typeof dialog.clear !== "function" ||
    typeof context.ui.router?.current !== "function" ||
    typeof context.keymap?.layer !== "function" ||
    typeof context.data?.session?.message?.list !== "function"
  ) {
    throw new Error("Native dialogs unavailable")
  }

  let open = false
  const close = () => {
    if (open) dialog.clear()
  }
  context.keymap.layer(() => ({
    mode: "global",
    commands: [{
      id: COMMAND,
      title: "Open activity timeline",
      group: "Session",
      palette: true,
      slash: { name: "activity-timeline" },
      enabled: () => {
        try { return context.ui.router.current().type === "session" } catch { return false }
      },
      run: () => {
        try {
          const route = context.ui.router.current()
          if (route.type !== "session") return
          dialog.show(
            () => (
              <ErrorBoundary fallback={<text>Activity timeline unavailable in this TUI. Esc closes.</text>}>
                <ActivityDialog context={context} sessionID={route.sessionID} close={close} />
              </ErrorBoundary>
            ),
            () => { open = false },
          )
          open = true
          dialog.set?.({ size: "large", centered: true })
        } catch { unavailable() }
      },
    }],
  }))
  return close
}

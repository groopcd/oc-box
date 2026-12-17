import { Plugin } from "@opencode/plugin"
import { UIState } from "./ui_state_rpc.js"
import { createMemory, PROTOCOL } from "./ui_state_memory.js"

export default Plugin.define({
  id: "oc-box.ui-state",
  async setup(context) {
    // One instance per native control location. No session/storage mutations.
    const memory = createMemory()
    let registration
    registration = await context.rpc.register(UIState, {
      ping: async () => ({ protocol: PROTOCOL }),
      report: async (input) => memory.report(input),
      release: async (input) => memory.release(input),
      snapshot: async (input) => memory.snapshot(input),
      tabAction: async (input) => {
        const snap = memory.snapshot({
          generation: input.generation,
          ownerClient: input.ownerClient,
        })
        if (
          snap.status !== "valid" ||
          (snap.source !== "owner-tui" && snap.source !== "single-tui") ||
          snap.tabsEnabled !== true ||
          typeof registration?.events?.emit !== "function"
        ) {
          return { accepted: false }
        }
        try {
          await registration.events.emit("tabAction", {
            generation: input.generation,
            targetClient: snap.client,
            action: input.action,
            sessionID: input.sessionID,
          })
          return { accepted: true }
        } catch {
          return { accepted: false }
        }
      },
    })
    return async () => {
      memory.clear()
      await registration.dispose()
    }
  },
})

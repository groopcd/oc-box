import { Plugin } from "@opencode/plugin/tui"
import { createEffect, createSignal, onCleanup, untrack } from "solid-js"
import { UIState } from "./ui_state_rpc.js"
import { createReporter, factoryRoot, MAX_TABS, nonce, sessionID } from "./ui_state_memory.js"

export default Plugin.define({
  id: "oc-box.ui-state.tui",
  setup(context) {
    const stopReporter = setupReporter(context)
    const stopFactory = setupFactoryCommand(context)
    const runtimeState = {}
    const runtimeListeners = new Set()
    const setRuntime = (key, value) => {
      if (runtimeState[key] === value) return
      runtimeState[key] = value
      for (const listener of runtimeListeners) {
        try {
          listener({ ...runtimeState })
        } catch {
          // Sidebar listener errors must never disrupt add-on setup.
        }
      }
    }
    const getRuntime = () => ({ ...runtimeState })
    const subscribeRuntime = (listener) => {
      runtimeListeners.add(listener)
      return () => { runtimeListeners.delete(listener) }
    }
    const stopPressure = process.env.OC_BOX_CONTAINER === "1" && typeof context.ui?.toast?.show === "function"
      ? setupAddon(context, () => import("./resource_pressure_tui.js"))
      : undefined
    const wantHistorySync = process.env.OC_BOX_CONTAINER === "1" &&
      process.env.OC_BOX_LIVE_HISTORY_SYNC_SIDEBAR === "1" &&
      typeof context.ui?.slot === "function"
    const wantFeaturesSidebar = process.env.OC_BOX_CONTAINER === "1" &&
      typeof process.env.OC_BOX_FEATURES_SIDEBAR === "string" &&
      process.env.OC_BOX_FEATURES_SIDEBAR.length > 0 &&
      typeof context.ui?.slot === "function"
    const { stopHistorySync, stopFeaturesSidebar } = (wantHistorySync || wantFeaturesSidebar)
      ? setupSidebars(context, {
        historySync: wantHistorySync,
        featuresSidebar: wantFeaturesSidebar,
        getRuntime,
        subscribeRuntime,
      })
      : {}
    const stopActivity = process.env.OC_BOX_ACTIVITY_TIMELINE === "1"
      ? setupAddon(
        context,
        () => import("./activity_timeline_tui.tsx"),
        "Activity timeline could not load; continuing without it.",
        (status) => setRuntime("activity_timeline", status),
      )
      : undefined
    const stopInline = process.env.OC_BOX_INLINE_TIMESTAMPS === "1"
      ? setupAddon(
        context,
        () => import("./inline_timestamps_tui.mjs"),
        "Inline timestamps unavailable; continuing without them.",
        (status) => setRuntime("inline_timestamps", status),
      )
      : undefined
    if (!process.env.OC_BOX_FILE_PREVIEW_ROOTS) {
      return stopActivity || stopInline || stopPressure || stopHistorySync || stopFeaturesSidebar || stopFactory ? async () => {
        stopFactory?.()
        stopActivity?.()
        stopInline?.()
        stopPressure?.()
        stopHistorySync?.()
        stopFeaturesSidebar?.()
        await stopReporter?.()
      } : stopReporter
    }
    let stopped = false
    let stopPreview
    const report = status => { process.stdout.write(`\x1b]778;oc-box-open:v1:${status}\x07`) }
    void import("./file_preview_tui.tsx").then(({ install }) => {
      if (stopped) return
      stopPreview = install(context)
      setRuntime("host_file_open", "active")
      report("ready")
    }).catch(() => {
      if (stopped) return
      stopPreview?.()
      stopPreview = undefined
      setRuntime("host_file_open", "unavailable")
      try {
        context.ui.toast.show({
          message: "Host file opening is off: this client does not provide a compatible native TUI hook.",
          variant: "warning",
        })
        report("unavailable-notified")
      } catch {
        // The launcher reports an unconfirmed hook after restoring the TTY.
      }
    })
    return async () => {
      stopped = true
      stopFactory?.()
      stopPreview?.()
      stopActivity?.()
      stopInline?.()
      stopPressure?.()
      stopHistorySync?.()
      stopFeaturesSidebar?.()
      await stopReporter?.()
    }
  },
})

// Why /factory cannot show its screens: fixed, each with what to do instead.
const FACTORY_INSTEAD = "Use 'oc-box tui' or 'oc-box factory' on your computer."
export const FACTORY_UNAVAILABLE = {
  command: `This OpenCode version cannot offer /factory. ${FACTORY_INSTEAD}`,
  client: `This OpenCode version cannot show Factory's screens. ${FACTORY_INSTEAD}`,
  off: `Factory's screens are off in this window. ${FACTORY_INSTEAD}`,
  old: "The running Factory is from an older release. Run 'oc-box stop' on your computer " +
    "(changes waiting to be applied carry over), then start the workspace again.",
  unreachable: `Factory cannot be reached from this window. ${FACTORY_INSTEAD}`,
}

function setupFactoryCommand(context) {
  // The host sets this flag for its owning launch.
  if (
    process.env.OC_BOX_FACTORY_TUI !== "1" ||
    process.env.OC_BOX_CONTAINER !== "1" ||
    !process.stdout.isTTY
  ) return
  const say = (message) => {
    try {
      context.ui.toast.show({ message, variant: "warning" })
    } catch {
      // Without toasts there is nowhere to say it.
    }
  }
  if (
    typeof context.keymap?.layer !== "function" ||
    typeof context.ui?.router?.current !== "function" ||
    typeof context.data?.session?.get !== "function" ||
    typeof context.data?.location?.default !== "function"
  ) return say(FACTORY_UNAVAILABLE.command)

  function selectedSession() {
    try {
      const route = context.ui.router.current()
      if (route.type !== "session" || !sessionID(route.sessionID)) return
      const id = route.sessionID
      const session = context.data.session.get(id)
      const directory = context.data.location.default()?.directory
      if (session?.id === id && factoryRoot(session, directory)) return id
    } catch {
      // Missing or incompatible native state leaves the command unavailable.
    }
  }

  // The host names a channel only when the screens can be served.
  const channel = process.env.OC_BOX_FACTORY_UI
  let screens
  let stopped = false
  const loading = /^[0-9a-f]{32}$/.test(channel ?? "")
    ? import("./factory_tui.tsx").then(({ install }) => {
      if (!stopped) screens = install(context, { name: channel })
    }).catch(() => {
      // An OpenCode release that cannot load them: /factory says so.
    })
    : undefined

  try {
    // OpenCode disposes the layer when the plugin is unloaded or reloaded.
    context.keymap.layer(() => ({
      mode: "global",
      commands: [{
        id: "oc-box.factory.open",
        title: "Open Factory",
        group: "Session",
        palette: true,
        slash: { name: "factory" },
        enabled: () => selectedSession() !== undefined,
        run: async () => {
          const id = selectedSession()
          if (id === undefined) return
          if (!loading) return say(FACTORY_UNAVAILABLE.off)
          await loading
          if (!screens) return say(FACTORY_UNAVAILABLE.client)
          const problem = await screens.open(id).catch(() => "channel")
          if (!problem) return
          say(problem === "orch-unsupported" ? FACTORY_UNAVAILABLE.old : FACTORY_UNAVAILABLE.unreachable)
        },
      }],
    }))
  } catch {
    // An incompatible command API must not disable the other add-ons.
  }
  if (channel !== undefined) {
    return () => {
      stopped = true
      screens?.close()
    }
  }
}

function setupSidebars(context, options) {
  let historyStopped = false
  let featuresStopped = false
  let disposeHistory
  let disposeFeatures
  const loaders = [
    options.historySync ? import("./history_sync_tui.tsx") : Promise.resolve(null),
    options.featuresSidebar ? import("./features_sidebar_tui.tsx") : Promise.resolve(null),
  ]
  void Promise.allSettled(loaders).then(([historyRes, featuresRes]) => {
    // Register in deterministic order: History sync first, then oc-box features.
    if (!historyStopped && historyRes.status === "fulfilled" && historyRes.value?.install) {
      try {
        disposeHistory = historyRes.value.install(context)
      } catch {
        // Optional sidebar failures must not prevent startup or other sections.
      }
    }
    if (!featuresStopped && featuresRes.status === "fulfilled" && featuresRes.value?.install) {
      try {
        disposeFeatures = featuresRes.value.install(context, {
          getRuntime: options.getRuntime,
          subscribeRuntime: options.subscribeRuntime,
        })
      } catch {
        // Optional sidebar failures must not prevent startup or other sections.
      }
    }
  })
  return {
    stopHistorySync: options.historySync
      ? () => {
        historyStopped = true
        try {
          disposeHistory?.()
        } catch {
          // Optional sidebar teardown must not interrupt reporter/preview cleanup.
        }
      }
      : undefined,
    stopFeaturesSidebar: options.featuresSidebar
      ? () => {
        featuresStopped = true
        try {
          disposeFeatures?.()
        } catch {
          // Optional sidebar teardown must not interrupt reporter/preview cleanup.
        }
      }
      : undefined,
  }
}

function setupAddon(context, load, warning, onState) {
  let stopped = false
  let failed = false
  let dispose
  const unavailable = () => {
    if (stopped) return
    failed = true
    onState?.("unavailable")
    if (!warning) return
    try {
      context.ui.toast.show({
        message: warning,
        variant: "warning",
      })
    } catch {
      // Older SDKs may not provide compatible notifications either.
    }
  }
  void load().then(({ install }) => {
    if (stopped) return
    dispose = warning ? install(context, unavailable) : install(context)
    if (!failed) onState?.("active")
  }).catch(unavailable)
  return () => {
    stopped = true
    try {
      dispose?.()
    } catch {
      // Optional add-on teardown must not interrupt reporter/preview cleanup.
    }
  }
}

function setupReporter(context) {
  // The launcher supplies NONSECRET per-process labels only to native TUI
  // clients. No global CLI plugin-list override, provider values or host reads.
  const client = process.env.OC_BOX_UI_STATE_CLIENT
  const generation = process.env.OC_BOX_UI_STATE_GENERATION
  if (!nonce(client) || !nonce(generation)) return
  const controlLocation = context.data.location.default()
  const [sequence, updateSequence] = context.storage.memory("sequence", { initial: { value: 0 } })
  let reporter
  const unregister = context.ui.slot({
    append: "app",
    render: () => {
      const [focus, setFocus] = createSignal("unknown")
      const rpc = context.client.rpc(UIState)
      reporter = createReporter(
        (method, input, signal) => rpc[method](input, { location: controlLocation, signal }),
        {
          client, generation,
          nextSequence() {
            return untrack(() => {
              let result
              updateSequence((draft) => { result = ++draft.value })
              return result
            })
          },
        },
      )
      const focused = () => setFocus("focused")
      const blurred = () => setFocus("blurred")
      context.renderer.on("focus", focused)
      context.renderer.on("blur", blurred)
      const stops = [
        context.data.on("server.connected", () => reporter.refresh()),
        context.data.on("plugin.updated", () => reporter.refresh()),
        context.data.on("config.updated", () => reporter.refresh()),
      ]
      if (typeof rpc.events?.on === "function") {
        try {
          const stopTabActions = rpc.events.on("tabAction", (ev) => {
            const data = ev && typeof ev === "object" && "data" in ev ? ev.data : ev
            if (!data || data.generation !== generation || data.targetClient !== client) return
            if (!sessionID(data.sessionID)) return
            if (typeof context.ui?.tabs?.enabled !== "function" || !context.ui.tabs.enabled()) return
            try {
              if (data.action === "close" && typeof context.ui.tabs.close === "function") {
                context.ui.tabs.close(data.sessionID)
              } else if (data.action === "open" && typeof context.ui.tabs.open === "function") {
                context.ui.tabs.open(data.sessionID)
              }
            } catch {
              // Cooperative tab sync must never disturb the running TUI.
            }
          })
          if (typeof stopTabActions === "function") stops.push(stopTabActions)
        } catch {
          // Older SDKs without RPC event subscription keep read-only reporting.
        }
      }
      createEffect(() => {
        // All reactive properties are read synchronously; never defer reading
        // the live route proxy into the asynchronous RPC request.
        const route = context.ui.router.current()
        const routeType = route.type
        const selected = routeType === "session" ? route.sessionID : null
        const tabsEnabled = context.ui.tabs.enabled()
        const entries = tabsEnabled ? context.ui.tabs.list() : []
        const tabs = entries.map((entry) => entry.sessionID)
        const active = entries.filter((entry) => entry.active).map((entry) => entry.sessionID)
        const common = { focus: focus() }
        if (tabs.length > MAX_TABS || !tabs.every(sessionID) ||
            (selected !== null && !sessionID(selected)) ||
            (tabsEnabled && routeType === "session" && active.length !== 1)) {
          reporter.publish({
            ...common, routeType: "unknown", selected: null,
            tabsEnabled: false, tabs: [], activeRoot: null,
          })
          return
        }
        reporter.publish({
          ...common, routeType, selected, tabsEnabled, tabs,
          activeRoot: tabsEnabled && routeType === "session" ? active[0] : null,
        })
      })
      onCleanup(() => {
        context.renderer.off("focus", focused)
        context.renderer.off("blur", blurred)
        stops.forEach((stop) => stop())
        void reporter.stop()
      })
      return null
    },
  })
  return async () => {
    unregister()
    await reporter?.stop()
  }
}

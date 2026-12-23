import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import test from "node:test"

import {
  FEATURE_ORDER,
  buildFeatureRows,
  collapsedSummary,
  parseFeaturesEnv,
} from "../src/oc_box/features_sidebar_state.mjs"

const memorySource = await readFile(new URL("../src/oc_box/ui_state_memory.js", import.meta.url))
const { sidebarOpenState } = await import("data:text/javascript;base64," + memorySource.toString("base64"))

const basePayload = {
  v: 1,
  role: "owner",
  features: {
    host_drop: "active",
    host_clipboard: "active_strict",
    host_file_open: "armed",
    image_preview: "off",
    live_history_sync: "active",
    activity_timeline: "armed",
    inline_timestamps: "off",
  },
}

test("parseFeaturesEnv accepts valid closed snapshots and cross-checks armed hooks", () => {
  const snap = parseFeaturesEnv(JSON.stringify(basePayload), {
    filePreviewRoots: true,
    activityTimeline: true,
    inlineTimestamps: false,
  })
  assert.ok(snap)
  assert.equal(snap.v, 1)
  assert.equal(snap.role, "owner")
  assert.equal(snap.features.host_file_open, "armed")
  assert.equal(snap.features.activity_timeline, "armed")

  const withVer = parseFeaturesEnv(
    JSON.stringify({ ...basePayload, version: "1.9.839" }),
    { filePreviewRoots: true, activityTimeline: true },
  )
  assert.ok(withVer)
  assert.equal(withVer.version, "1.9.839")

  // Armed hooks without matching launch env flags fail closed to unavailable.
  const allArmed = {
    ...basePayload,
    features: { ...basePayload.features, inline_timestamps: "armed" },
  }
  const crossChecked = parseFeaturesEnv(JSON.stringify(allArmed), {
    filePreviewRoots: false,
    activityTimeline: false,
    inlineTimestamps: false,
  })
  assert.ok(crossChecked)
  assert.equal(crossChecked.features.host_file_open, "unavailable")
  assert.equal(crossChecked.features.activity_timeline, "unavailable")
  assert.equal(crossChecked.features.inline_timestamps, "unavailable")
})

test("parseFeaturesEnv rejects invalid schema, unknown keys, bad enums, and oversize input", () => {
  assert.equal(parseFeaturesEnv(undefined), null)
  assert.equal(parseFeaturesEnv(""), null)
  assert.equal(parseFeaturesEnv("not json"), null)
  assert.equal(parseFeaturesEnv("null"), null)
  assert.equal(parseFeaturesEnv("[]"), null)
  assert.equal(parseFeaturesEnv(JSON.stringify({ ...basePayload, v: 2 })), null)
  assert.equal(parseFeaturesEnv(JSON.stringify({ ...basePayload, v: true })), null)
  assert.equal(parseFeaturesEnv(JSON.stringify({ ...basePayload, v: "1" })), null)
  assert.equal(parseFeaturesEnv(JSON.stringify({ ...basePayload, role: "admin" })), null)
  assert.equal(parseFeaturesEnv(JSON.stringify({ ...basePayload, extra: true })), null)
  for (const badVer of ["1.9.839.dev0", "1.9.839+gabc", "v1.9.839", "01.9.8", "1.9", "", 123, null]) {
    assert.equal(parseFeaturesEnv(JSON.stringify({ ...basePayload, version: badVer })), null)
  }

  const missingKey = { ...basePayload, features: { ...basePayload.features } }
  delete missingKey.features.host_drop
  assert.equal(parseFeaturesEnv(JSON.stringify(missingKey)), null)

  const extraKey = { ...basePayload, features: { ...basePayload.features, unknown: "active" } }
  assert.equal(parseFeaturesEnv(JSON.stringify(extraKey)), null)

  const badState = { ...basePayload, features: { ...basePayload.features, host_drop: "owner_only" } }
  assert.equal(parseFeaturesEnv(JSON.stringify(badState)), null)

  // Oversize payload (>1024 UTF-8 bytes), including multi-byte UTF-8 where .length <= 1024.
  const huge = " ".repeat(1025) + JSON.stringify(basePayload)
  assert.equal(parseFeaturesEnv(huge), null)
  const multibyte = "\u2026".repeat(400) // 400 chars, 1200 UTF-8 bytes
  assert.ok(multibyte.length <= 1024)
  assert.equal(parseFeaturesEnv(multibyte), null)
})

test("buildFeatureRows sorts Off rows to the end and reflects runtime hook overrides", () => {
  const snap = parseFeaturesEnv(JSON.stringify(basePayload), {
    filePreviewRoots: true,
    activityTimeline: true,
  })
  // Before runtime hooks finish loading: armed hooks render as Loading.
  const loadingRows = buildFeatureRows(snap, {})
  assert.equal(loadingRows.length, FEATURE_ORDER.length)
  assert.deepEqual(
    loadingRows.map((r) => [r.id, r.state, r.icon, r.statusText, r.iconTone]),
    [
      ["host_drop", "active", "●", "Active", "success"],
      ["host_clipboard", "active_strict", "●", "Active · strict", "success"],
      ["host_file_open", "loading", "◌", "Loading", "muted"],
      ["live_history_sync", "active", "●", "Active", "success"],
      ["activity_timeline", "loading", "◌", "Loading", "muted"],
      ["image_preview", "off", "○", "Off", "muted"],
      ["inline_timestamps", "off", "○", "Off", "muted"],
    ],
  )
  assert.equal(collapsedSummary(loadingRows), "3 active")

  // Once runtime hooks resolve: active goes in green group, unavailable goes in warning group, off stays at end.
  const resolvedRows = buildFeatureRows(snap, {
    host_file_open: "active",
    activity_timeline: "unavailable",
  })
  assert.deepEqual(
    resolvedRows.map((r) => [r.id, r.state, r.icon, r.statusText, r.iconTone, r.statusTone]),
    [
      ["host_drop", "active", "●", "Active", "success", "muted"],
      ["host_clipboard", "active_strict", "●", "Active · strict", "success", "muted"],
      ["host_file_open", "active", "●", "Active", "success", "muted"],
      ["live_history_sync", "active", "●", "Active", "success", "muted"],
      ["activity_timeline", "unavailable", "●", "Unavailable", "warning", "warning"],
      ["image_preview", "off", "○", "Off", "muted", "muted"],
      ["inline_timestamps", "off", "○", "Off", "muted", "muted"],
    ],
  )
  assert.equal(collapsedSummary(resolvedRows), "4 active, 1 skipped")

  // Every rendered line fits comfortably within OpenCode's 37-column sidebar inner width.
  for (const row of resolvedRows) {
    const lineWidth = row.icon.length + 1 + row.label.length + 1 + row.statusText.length
    assert.ok(lineWidth <= 37, `Row too wide (${lineWidth}): ${row.label} / ${row.statusText}`)
  }
})

test("buildFeatureRows handles attached client states (skipped, owner_only, next_owner) with Off at bottom", () => {
  const attached = parseFeaturesEnv(
    JSON.stringify({
      v: 1,
      role: "client",
      features: {
        host_drop: "skipped",
        host_clipboard: "off",
        host_file_open: "skipped",
        image_preview: "next_owner",
        live_history_sync: "active",
        activity_timeline: "owner_only",
        inline_timestamps: "off",
      },
    }),
  )
  const rows = buildFeatureRows(attached)
  assert.deepEqual(
    rows.map((r) => [r.id, r.state, r.statusText]),
    [
      ["live_history_sync", "active", "Active"],
      ["host_drop", "skipped", "Skipped"],
      ["host_file_open", "skipped", "Skipped"],
      ["image_preview", "next_owner", "Next launch"],
      ["activity_timeline", "owner_only", "Owner only"],
      ["host_clipboard", "off", "Off"],
      ["inline_timestamps", "off", "Off"],
    ],
  )
  assert.equal(collapsedSummary(rows), "1 active, 4 skipped")
})

function fakeStorage(saved = new Map()) {
  return {
    store(key, { initial }) {
      if (!saved.has(key)) saved.set(key, { ...initial })
      const value = saved.get(key)
      return [value, async (mutate) => { mutate(value) }]
    },
  }
}

const fakeSignal = (value) => [() => value, (next) => { value = next(value) }]

test("sidebarOpenState remembers each section across remounts", () => {
  const storage = fakeStorage()
  const noSignal = () => assert.fail("durable storage must be used")
  const [open, toggle] = sidebarOpenState({ storage }, "features-view", noSignal)
  assert.equal(open(), true)
  toggle()
  const [remounted, toggleRemounted] = sidebarOpenState({ storage }, "features-view", noSignal)
  assert.equal(remounted(), false)
  assert.equal(sidebarOpenState({ storage }, "history-sync-view", noSignal)[0](), true)
  toggleRemounted()
  assert.equal(open(), true)
})

test("sidebarOpenState keeps toggling without durable storage", () => {
  for (const context of [{}, { storage: {} }]) {
    const [open, toggle] = sidebarOpenState(context, "features-view", fakeSignal)
    assert.equal(open(), true)
    toggle()
    assert.equal(open(), false)
  }
})

test("sidebarOpenState tolerates a damaged value and a failed save", async () => {
  const value = {}
  const storage = { store: () => [value, async (mutate) => { mutate(value); throw new Error("synthetic") }] }
  const [open, toggle] = sidebarOpenState({ storage }, "features-view", fakeSignal)
  assert.equal(open(), true)
  toggle()
  await new Promise((resolve) => setImmediate(resolve))
  assert.equal(open(), false)
})

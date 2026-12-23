import assert from "node:assert/strict"
import { spawn } from "node:child_process"
import { once } from "node:events"
import {
  chmodSync,
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"

import {
  DEFAULT_DIR_NAME,
  FRESH_SECONDS,
  collapsedSummary,
  formatSidebarStatus,
  progressBar,
  readStatus,
} from "../src/oc_box/history_sync_status.mjs"

function writer(pid) {
  const raw = readFileSync(`/proc/${pid}/stat`, "utf8")
  return {
    pid,
    start_ticks: Number(raw.slice(raw.lastIndexOf(") ") + 2).split(" ")[19]),
  }
}

const baseSnapshot = {
  version: 1,
  generation: "a".repeat(32),
  writer: writer(process.pid),
  state: "synced",
  reason: null,
  synced: 14,
  total: 14,
  pending: 0,
  busy: 0,
  percent: 100,
  updated_at: 100,
}

function statusFixture(t, dirName = DEFAULT_DIR_NAME) {
  const dev = mkdtempSync(join(tmpdir(), "oc-box-history-sync-js-"))
  t.after(() => rmSync(dev, { recursive: true, force: true }))
  const shm = join(dev, "shm")
  mkdirSync(shm, { mode: 0o700 })
  const directory = join(shm, dirName)
  mkdirSync(directory, { mode: 0o700 })
  const status = join(directory, "status.json")
  const write = (data) =>
    writeFileSync(status, JSON.stringify(data), { mode: 0o600 })
  return { dev, shm, directory, status, write }
}

test("readStatus accepts valid private snapshots and enforces freshness, schema, and filesystem bounds", (t) => {
  const { dev, shm, directory, status, write } = statusFixture(t)
  write(baseSnapshot)

  // Valid exact read and boundary freshness (FRESH_SECONDS = 45, future skew <= 1s).
  assert.equal(FRESH_SECONDS, 45)
  assert.deepEqual(readStatus(100, dev), baseSnapshot)
  assert.deepEqual(readStatus(145, dev), baseSnapshot)
  assert.deepEqual(readStatus(99, dev), baseSnapshot)
  assert.equal(readStatus(145.1, dev), undefined)
  assert.equal(readStatus(98.9, dev), undefined)

  // Reject invalid closed-schema fields, enums, ranges, and extra keys.
  const invalidPayloads = [
    { ...baseSnapshot, version: 2 },
    { ...baseSnapshot, version: true },
    { ...baseSnapshot, generation: "A".repeat(32) },
    { ...baseSnapshot, generation: "short" },
    { ...baseSnapshot, state: "running" },
    { ...baseSnapshot, reason: "raw-error-text" },
    { ...baseSnapshot, synced: -1 },
    { ...baseSnapshot, total: 100000 },
    { ...baseSnapshot, pending: 1.5 },
    { ...baseSnapshot, busy: "0" },
    { ...baseSnapshot, percent: -1 },
    { ...baseSnapshot, percent: 101 },
    { ...baseSnapshot, percent: 50.5 },
    { ...baseSnapshot, updated_at: 0 },
    { ...baseSnapshot, session_id: "ses_must_not_exist" },
    { ...baseSnapshot, host_path: "/home/user/project" },
    (() => {
      const missing = { ...baseSnapshot }
      delete missing.busy
      return missing
    })(),
    { ...baseSnapshot, reason: "x".repeat(4096) },
  ]
  for (const payload of invalidPayloads) {
    write(payload)
    assert.equal(readStatus(100, dev), undefined)
  }

  // Reject unsafe file modes, hardlinks, symlinks, unsafe dir modes, and bad dirNames.
  write(baseSnapshot)
  chmodSync(status, 0o644)
  assert.equal(readStatus(100, dev), undefined)

  chmodSync(status, 0o600)
  assert.deepEqual(readStatus(100, dev), baseSnapshot)

  const hardlink = join(directory, "extra-link")
  linkSync(status, hardlink)
  assert.equal(readStatus(100, dev), undefined)
  rmSync(hardlink)
  assert.deepEqual(readStatus(100, dev), baseSnapshot)

  rmSync(status)
  symlinkSync("/dev/null", status)
  assert.equal(readStatus(100, dev), undefined)
  rmSync(status)

  write(baseSnapshot)
  chmodSync(directory, 0o750)
  assert.equal(readStatus(100, dev), undefined)
  chmodSync(directory, 0o700)

  assert.equal(readStatus(100, dev, "../etc"), undefined)
  assert.equal(readStatus(100, dev, "a/b"), undefined)
  assert.equal(readStatus(100, dev, ".."), undefined)

  // Symlinked status directory itself must be refused.
  const linkedName = "linked-status-dir"
  symlinkSync(directory, join(shm, linkedName))
  assert.equal(readStatus(100, dev, linkedName), undefined)
})

test("readStatus verifies real /dev/shm tmpfs when reading default /dev", (t) => {
  if (!existsSync("/dev/shm")) return
  const dir = mkdtempSync(join("/dev/shm", "oc-box-history-sync-test-"))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  chmodSync(dir, 0o700)
  const dirName = dir.split("/").pop()
  writeFileSync(join(dir, "status.json"), JSON.stringify(baseSnapshot), { mode: 0o600 })
  assert.deepEqual(readStatus(100, "/dev", dirName), baseSnapshot)
})

test("readStatus binds to exact live writer PID and start_ticks and rejects dead writers", async (t) => {
  const { dev, write } = statusFixture(t)
  const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 60000)"], {
    stdio: "ignore",
  })
  const exited = once(child, "exit")
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill()
    await exited
  })
  await once(child, "spawn")

  const live = { ...baseSnapshot, writer: writer(child.pid) }
  write({ ...live, writer: undefined })
  assert.equal(readStatus(100, dev), undefined)

  write({ ...live, writer: { ...live.writer, start_ticks: live.writer.start_ticks + 1 } })
  assert.equal(readStatus(100, dev), undefined)

  write(live)
  assert.deepEqual(readStatus(100, dev), live)

  child.kill("SIGKILL")
  await exited
  assert.equal(readStatus(100, dev), undefined)
})

test("formatSidebarStatus covers every state, reason, zero-session, disabled, and missing case", () => {
  assert.deepEqual(formatSidebarStatus(null, { liveEnabled: false }), {
    icon: "○",
    label: "Off",
    detail: "syncs on Quit",
    tone: "muted",
    percent: null,
  })
  assert.equal(formatSidebarStatus(null), null)
  assert.equal(formatSidebarStatus(undefined), null)
  assert.equal(formatSidebarStatus({ state: "unknown" }), null)

  assert.deepEqual(
    formatSidebarStatus({ ...baseSnapshot, state: "synced", synced: 14, total: 14, percent: 100 }),
    { icon: "●", label: "Synced", detail: "14/14", tone: "success", percent: 100 },
  )
  assert.deepEqual(
    formatSidebarStatus({ ...baseSnapshot, state: "synced", synced: 0, total: 0, percent: 100 }),
    { icon: "●", label: "Synced", detail: "", tone: "success", percent: 100 },
  )
  assert.deepEqual(
    formatSidebarStatus({ ...baseSnapshot, state: "syncing", synced: 11, total: 14, pending: 3, percent: 78 }),
    { icon: "◐", label: "Syncing", detail: "11/14", tone: "info", percent: 78 },
  )
  assert.deepEqual(
    formatSidebarStatus({ ...baseSnapshot, state: "paused", reason: "active", synced: 12, total: 14, pending: 0, busy: 2, percent: 85 }),
    { icon: "●", label: "Synced", detail: "12/14 (2 active)", tone: "success", percent: 85 },
  )
  assert.deepEqual(
    formatSidebarStatus({ ...baseSnapshot, state: "paused", reason: "active", synced: 10, total: 14, pending: 2, busy: 2, percent: 71 }),
    { icon: "◐", label: "Waiting", detail: "10/14 (2 active)", tone: "info", percent: 71 },
  )
  assert.deepEqual(
    formatSidebarStatus({ ...baseSnapshot, state: "paused", reason: "active", synced: 0, total: 0, pending: 0, busy: 0, percent: 0 }),
    { icon: "●", label: "Synced", detail: "active", tone: "success", percent: null },
  )
  assert.deepEqual(
    formatSidebarStatus({ ...baseSnapshot, state: "deferred", reason: "host-service", synced: 13, total: 14, pending: 1, percent: 92 }),
    { icon: "◌", label: "Deferred", detail: "13/14 · host service", tone: "warning", percent: 92 },
  )
  assert.deepEqual(
    formatSidebarStatus({ ...baseSnapshot, state: "deferred", reason: "lock-busy", synced: 13, total: 14, pending: 1, percent: 92 }),
    { icon: "◌", label: "Deferred", detail: "13/14 · busy", tone: "warning", percent: 92 },
  )
  assert.deepEqual(
    formatSidebarStatus({ ...baseSnapshot, state: "deferred", reason: "quit-sync", synced: 13, total: 14, pending: 1, percent: 92 }),
    { icon: "◌", label: "Deferred", detail: "13/14 · on exit", tone: "warning", percent: 92 },
  )
  assert.deepEqual(
    formatSidebarStatus({ ...baseSnapshot, state: "starting", synced: 0, total: 0, percent: 0 }),
    { icon: "◌", label: "Starting", detail: "checking...", tone: "muted", percent: null },
  )
  assert.deepEqual(
    formatSidebarStatus({ ...baseSnapshot, state: "error", reason: "error", synced: 7, total: 10, pending: 3, percent: 70 }),
    { icon: "!", label: "Retry pending", detail: "7/10", tone: "warning", percent: 70 },
  )
  assert.deepEqual(
    formatSidebarStatus({ ...baseSnapshot, state: "error", reason: "error", synced: 0, total: 0, pending: 0, percent: 0 }),
    { icon: "!", label: "Retry pending", detail: "waiting", tone: "warning", percent: null },
  )
})

test("progressBar renders compact bounded bars and never shows full before 100%", () => {
  assert.equal(progressBar(0), "░░░░░░░░░░")
  assert.equal(progressBar(50), "█████░░░░░")
  assert.equal(progressBar(78), "████████░░")
  assert.equal(progressBar(99), "█████████░")
  assert.equal(progressBar(100), "██████████")
  assert.equal(progressBar(50, 4), "██░░")
  assert.equal(progressBar(-1), "")
  assert.equal(progressBar(101), "")
  assert.equal(progressBar(50.5), "")
  assert.equal(progressBar(null), "")
  assert.equal(progressBar(50, 0), "")
})

test("collapsedSummary returns percentage when numeric or label otherwise", () => {
  assert.equal(collapsedSummary(formatSidebarStatus({ ...baseSnapshot, state: "syncing", synced: 11, total: 14, percent: 78 })), "78%")
  assert.equal(collapsedSummary(formatSidebarStatus({ ...baseSnapshot, state: "synced", synced: 14, total: 14, percent: 100 })), "100%")
  assert.equal(collapsedSummary(formatSidebarStatus({ ...baseSnapshot, state: "starting", synced: 0, total: 0, percent: 0 })), "Starting")
  assert.equal(collapsedSummary(formatSidebarStatus(null, { liveEnabled: false })), "Off")
  assert.equal(collapsedSummary(null), "")
  assert.equal(collapsedSummary({}), "")
})

test("collapsedSummary names warnings instead of hiding them behind a percentage", () => {
  assert.equal(collapsedSummary(formatSidebarStatus({ ...baseSnapshot, state: "deferred", reason: "busy", synced: 11, total: 14, percent: 78 })), "Deferred")
  assert.equal(collapsedSummary(formatSidebarStatus({ ...baseSnapshot, state: "error", synced: 3, total: 14, percent: 21 })), "Retry pending")
})

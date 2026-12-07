import assert from "node:assert/strict"
import { spawn } from "node:child_process"
import { once } from "node:events"
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"

// The generated package declares type=module; the source tree does not.
const url = new URL("../src/oc_box/resource_pressure_tui.js", import.meta.url)
const { install, readStatus } = await import(`data:text/javascript;base64,${readFileSync(url).toString("base64")}`)

function writer(pid) {
  const raw = readFileSync(`/proc/${pid}/stat`, "utf8")
  return { pid, start_ticks: Number(raw.slice(raw.lastIndexOf(") ") + 2).split(" ")[19]) }
}

const row = { used: 700, limit: 1000, headroom: 300, peak: null, denials: null, level: "healthy" }
const snapshot = {
  version: 1,
  generation: "a".repeat(32),
  writer: writer(process.pid),
  observed_at: 100,
  status: "healthy",
  resources: { tasks: row, cpu: row, memory: row, swap: row },
}

function statusFile(t) {
  const dev = mkdtempSync(join(tmpdir(), "oc-box-pressure-js-"))
  t.after(() => rmSync(dev, { recursive: true, force: true }))
  const directory = join(dev, "shm", "oc-box-pressure")
  mkdirSync(directory, { recursive: true, mode: 0o700 })
  const status = join(directory, "status.json")
  const write = data => writeFileSync(status, JSON.stringify(data), { mode: 0o600 })
  return { dev, directory, status, write }
}

test("the advisory reader bounds regular private snapshots and refuses stale or redirected entries", (t) => {
  const { dev, directory, status, write } = statusFile(t)
  write(snapshot)
  assert.deepEqual(readStatus(100, dev), snapshot)
  assert.equal(readStatus(111, dev), undefined)
  assert.equal(readStatus(98, dev), undefined)
  write({ ...snapshot, action: { resource: "cpu", outcome: "arbitrary text" } })
  assert.equal(readStatus(100, dev), undefined)
  write({ ...snapshot, oversized: "x".repeat(4096) })
  assert.equal(readStatus(100, dev), undefined)
  write(snapshot)
  chmodSync(status, 0o640)
  assert.equal(readStatus(100, dev), undefined)
  rmSync(status)
  symlinkSync("/dev/null", status)
  assert.equal(readStatus(100, dev), undefined)
  rmSync(status)
  write(snapshot)
  chmodSync(directory, 0o750)
  assert.equal(readStatus(100, dev), undefined)
})

test("fresh snapshots require the same live writer and cannot outlive its exit", async (t) => {
  const { dev, write } = statusFile(t)
  const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 60000)"], { stdio: "ignore" })
  const exited = once(child, "exit")
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill()
    await exited
  })
  await once(child, "spawn")
  const live = { ...snapshot, writer: writer(child.pid) }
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

test("the passing client gate permits edge-triggered toasts and a read-only palette command", async (t) => {
  const originalGate = process.env.OC_BOX_CONTAINER
  t.after(() => {
    if (originalGate === undefined) delete process.env.OC_BOX_CONTAINER
    else process.env.OC_BOX_CONTAINER = originalGate
  })
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] })
  const toasts = []
  const alerts = []
  let command
  let disposed = 0
  const context = {
    ui: { toast: { show: (toast) => toasts.push(toast) }, dialog: { alert: (dialog) => alerts.push(dialog) } },
    keymap: {
      layer(create) {
        command = create().commands[0]
        return () => { disposed += 1 }
      },
    },
  }
  delete process.env.OC_BOX_CONTAINER
  assert.equal(install(context), undefined)
  process.env.OC_BOX_CONTAINER = "1"
  assert.equal(install({}), undefined)

  let current = snapshot
  const stop = install(context, () => current)
  assert.equal(command.title, "Resource status")
  assert.equal(command.palette, true)
  t.mock.timers.tick(1)
  assert.equal(toasts.length, 0)
  current = {
    ...snapshot,
    status: "warning",
    resources: { ...snapshot.resources, cpu: { ...row, level: "warning" } },
  }
  t.mock.timers.tick(2000)
  assert.match(toasts.at(-1).message, /CPU: warning/)
  t.mock.timers.tick(2000)
  assert.equal(toasts.length, 1)

  current = {
    ...current,
    status: "critical",
    resources: { ...current.resources, cpu: { ...row, level: "critical" } },
    action: { resource: "cpu", outcome: "unverified" },
  }
  t.mock.timers.tick(2000)
  assert.match(toasts.at(-1).message, /CPU: critical\nCPU: limit change could not be verified/)
  t.mock.timers.tick(2000)
  assert.equal(toasts.length, 2)
  await command.run()
  assert.match(alerts.at(-1).message, /CPU: 0.70 cores \/ 1.00 cores/)
  current = undefined
  await command.run()
  assert.match(alerts.at(-1).message, /unavailable/)
  stop()
  stop()
  t.mock.timers.tick(20000)
  assert.equal(disposed, 1)
  assert.equal(toasts.length, 2)
})

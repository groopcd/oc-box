import { constants, closeSync, fstatSync, lstatSync, openSync, readSync, statfsSync } from "node:fs"

const RESOURCES = {
  tasks: "Tasks",
  cpu: "CPU",
  memory: "Memory",
  swap: "Swap",
}
const ACTIONS = {
  applied: "limit change verified.",
  unavailable: "automatic limit change unavailable.",
  unverified: "limit change could not be verified.",
  ceiling: "automatic increase reached its configured ceiling.",
  reserve: "automatic increase lacked verified spare capacity.",
}
const LEVELS = ["unavailable", "healthy", "warning", "critical"]
const COUNTS = ["used", "limit", "headroom", "peak", "denials"]
const FIELDS = new Set([
  "version", "generation", "writer", "observed_at", "status", "resources", "container", "started_at", "action",
])
const MAX_FILE = 4096
const MAX_PID = 0x7fffffff
const PROC_SUPER_MAGIC = 0x9fa0
const FRESH_SECONDS = 10
const INTERVAL_MS = 2000
const NOTICE_INTERVAL_MS = 20000

function object(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value)
}

function count(value) {
  return value === null || (Number.isSafeInteger(value) && value >= 0)
}

function validWriter(writer) {
  return object(writer) && Object.keys(writer).length === 2 &&
    Number.isInteger(writer.pid) && writer.pid > 0 && writer.pid <= MAX_PID &&
    Number.isSafeInteger(writer.start_ticks) && writer.start_ticks > 0
}

function parseStatus(raw, now) {
  const data = JSON.parse(raw)
  if (!object(data) || data.version !== 1 ||
      !Object.keys(data).every(key => FIELDS.has(key)) ||
      typeof data.generation !== "string" || !/^[0-9a-f]{32}$/.test(data.generation) ||
      !validWriter(data.writer) ||
      ("container" in data && (typeof data.container !== "string" || !/^[0-9a-f]{64}$/.test(data.container))) ||
      ("started_at" in data && (typeof data.started_at !== "string" || !/^[A-Za-z0-9_.:+ -]{1,64}$/.test(data.started_at))) ||
      !Number.isFinite(data.observed_at) || data.observed_at <= 0 ||
      now - data.observed_at > FRESH_SECONDS ||
      data.observed_at - now > 1 || !LEVELS.includes(data.status) ||
      !object(data.resources) || Object.keys(data.resources).length !== Object.keys(RESOURCES).length) return
  for (const resource of Object.keys(RESOURCES)) {
    const row = data.resources[resource]
    if (!object(row) || Object.keys(row).length !== COUNTS.length + 1 ||
        !LEVELS.includes(row.level) || !COUNTS.every(key => count(row[key]))) return
  }
  if (data.action !== undefined && (!object(data.action) ||
      Object.keys(data.action).length !== 2 ||
      typeof data.action.resource !== "string" || typeof data.action.outcome !== "string" ||
      !Object.hasOwn(RESOURCES, data.action.resource) ||
      !Object.hasOwn(ACTIONS, data.action.outcome))) return
  return data
}

function same(left, right) {
  return left.ino === right.ino && left.dev === right.dev
}

function privateDirectory(info, parent, uid) {
  return info.isDirectory() && info.dev === parent.dev &&
    info.uid === uid && (info.mode & 0o7777n) === 0o700n
}

function privateFile(info, parent, uid) {
  return info.isFile() && info.dev === parent.dev && info.uid === uid &&
    info.nlink === 1n && (info.mode & 0o7777n) === 0o600n &&
    info.size > 0 && info.size <= MAX_FILE
}

function boundedRead(file) {
  const buffer = Buffer.alloc(MAX_FILE + 1)
  let length = 0
  while (length < buffer.length) {
    const read = readSync(file, buffer, length, buffer.length - length, null)
    if (read === 0) break
    length += read
  }
  if (length <= MAX_FILE) return buffer.subarray(0, length)
}

// Node does not expose openat. Use only magic links for our own pinned FDs.
const beneath = (fd, name) => `/proc/self/fd/${fd}/${name}`

function currentWriter(writer, open, directoryFlags, readFlags, owner) {
  const proc = open("/proc", directoryFlags)
  if (statfsSync(`/proc/self/fd/${proc}`).type !== PROC_SUPER_MAGIC) return false
  const process = open(beneath(proc, String(writer.pid)), directoryFlags)
  const processInfo = fstatSync(process, { bigint: true })
  if (processInfo.uid !== owner || processInfo.dev !== fstatSync(proc, { bigint: true }).dev) return false
  const file = open(beneath(process, "stat"), readFlags)
  const info = fstatSync(file, { bigint: true })
  if (!info.isFile() || info.dev !== processInfo.dev) return false
  const raw = boundedRead(file)?.toString("utf8")
  const end = raw?.lastIndexOf(") ")
  // comm may itself contain spaces and closing parentheses. Use the final
  // delimiter, and reject zombie/dead states even while procfs retains the PID.
  if (!(end > 0) || !raw.startsWith(`${writer.pid} (`)) return false
  const fields = raw.substring(end + 2).trimEnd().split(" ")
  const start = fields[19]
  return /^[RSDTtKWPI]$/.test(fields[0]) &&
    typeof start === "string" && /^[0-9]{1,16}$/.test(start) && Number(start) === writer.start_ticks
}

export function readStatus(now = Date.now() / 1000, devDirectory = "/dev") {
  const { O_RDONLY, O_NOFOLLOW, O_DIRECTORY, O_NONBLOCK } = constants
  if (!O_NOFOLLOW || !O_DIRECTORY || !O_NONBLOCK || typeof process.geteuid !== "function") return
  const directoryFlags = O_RDONLY | O_NOFOLLOW | O_DIRECTORY
  const readFlags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK
  const uid = process.geteuid()
  const fds = []
  function open(path, flags) {
    const fd = openSync(path, flags)
    fds.push(fd)
    return fd
  }
  try {
    const dev = open(devDirectory, directoryFlags)
    const shmPath = beneath(dev, "shm")
    const shm = open(shmPath, directoryFlags)
    const shmInfo = fstatSync(shm, { bigint: true })
    const parentPath = beneath(shm, "oc-box-pressure")
    const parent = open(parentPath, directoryFlags)
    const parentInfo = fstatSync(parent, { bigint: true })
    const owner = BigInt(uid)
    if (!privateDirectory(parentInfo, shmInfo, owner)) return

    const path = beneath(parent, "status.json")
    const named = lstatSync(path, { bigint: true })
    if (!privateFile(named, parentInfo, owner)) return
    const file = open(path, readFlags)
    const info = fstatSync(file, { bigint: true })
    if (!same(named, info) || !privateFile(info, parentInfo, owner)) return
    const buffer = boundedRead(file)
    if (buffer?.length !== Number(info.size) || !same(shmInfo, lstatSync(shmPath, { bigint: true }))) return
    const currentParent = lstatSync(parentPath, { bigint: true })
    if (!same(parentInfo, currentParent) || !privateDirectory(currentParent, shmInfo, owner)) return
    const status = parseStatus(buffer.toString("utf8"), now)
    if (status && currentWriter(status.writer, open, directoryFlags, readFlags, owner)) return status
  } catch {
    return undefined
  } finally {
    for (const fd of fds.reverse()) {
      try { closeSync(fd) } catch { /* The advisory reader has no recovery operation. */ }
    }
  }
}

function actionText({ resource, outcome }) {
  return `${RESOURCES[resource]}: ${ACTIONS[outcome]}`
}

function valueText(value, resource) {
  if (value === null) return "unknown"
  if (resource === "cpu") return `${(value / 1000).toFixed(2)} cores`
  if (resource === "memory" || resource === "swap") return `${(value / 1048576).toFixed(1)} MiB`
  return String(value)
}

function summary(data) {
  if (!data) return "Workspace resource readings are unavailable."
  const lines = Object.entries(RESOURCES).map(([resource, label]) => {
    const row = data.resources[resource]
    return `${label}: ${valueText(row.used, resource)} / ${valueText(row.limit, resource)} · ${row.level}`
  })
  if (data.action) lines.push(`Last automatic update: ${actionText(data.action)}`)
  return lines.join("\n")
}

export function install(context, read = readStatus) {
  if (process.env.OC_BOX_CONTAINER !== "1" || typeof context.ui?.toast?.show !== "function") return

  let stopped = false
  let timer
  let generation
  let previousPressure
  let previousAction
  let lastRank = 0
  let nextNotice = 0

  function toast(message, variant) {
    // The Factory screens count no row as read while this covers it.
    globalThis[Symbol.for("oc-box.toast-until")] = Date.now() + 5500
    try { context.ui.toast.show({ title: "Resource status", message, variant, duration: 5000 }) } catch {
      // Optional presentation cannot affect the native client's operation.
    }
  }

  function notify(data) {
    if (!data) return
    if (generation !== data.generation) {
      generation = data.generation
      previousPressure = previousAction = undefined
      lastRank = nextNotice = 0
    }
    const pressure = Object.entries(RESOURCES).filter(([resource]) =>
      ["warning", "critical"].includes(data.resources[resource].level))
    const key = pressure.map(([resource]) => `${resource}:${data.resources[resource].level}`).join(" ")
    const rank = Math.max(0, ...pressure.map(([resource]) => LEVELS.indexOf(data.resources[resource].level)))
    const notices = []
    let variant = "warning"
    const now = Date.now()
    if (!key) previousPressure = undefined
    if (key && key !== previousPressure && (now >= nextNotice || rank > lastRank)) {
      notices.push(pressure.map(([resource, label]) => `${label}: ${data.resources[resource].level}`).join(" · "))
      previousPressure = key
      nextNotice = now + NOTICE_INTERVAL_MS
      lastRank = rank
    }
    const action = data.action && actionText(data.action)
    if (action && action !== previousAction) {
      if (!notices.length && data.action.outcome === "applied") variant = "success"
      notices.push(action)
    }
    previousAction = action
    if (notices.length) toast(notices.join("\n"), variant)
  }

  function poll() {
    if (stopped) return
    try { notify(read()) } catch {
      // Unsupported file or UI APIs must not interrupt the native client.
    } finally {
      if (!stopped) timer = setTimeout(poll, INTERVAL_MS)
    }
  }

  async function showStatus() {
    if (stopped) return
    const message = summary(read())
    try {
      if (typeof context.ui.dialog?.alert === "function") {
        await context.ui.dialog.alert({ title: "Resource status", message })
        return
      }
    } catch {
      // Older SDKs may support only the toast.
    }
    if (!stopped) toast(message, "info")
  }

  let removeLayer
  try {
    removeLayer = context.keymap?.layer?.(() => ({
      mode: "global",
      commands: [{
        id: "oc-box.resource-status",
        title: "Resource status",
        group: "Workspace",
        palette: true,
        run: showStatus,
      }],
    }))
  } catch {
    // Keep warnings on clients with toasts but no compatible command layer.
  }
  timer = setTimeout(poll, 0)
  return () => {
    if (stopped) return
    stopped = true
    clearTimeout(timer)
    if (typeof removeLayer === "function") removeLayer()
  }
}

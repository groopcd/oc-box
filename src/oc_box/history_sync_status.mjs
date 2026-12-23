import { constants, closeSync, fstatSync, lstatSync, openSync, readSync, statfsSync } from "node:fs"

export const FRESH_SECONDS = 45
export const DEFAULT_DIR_NAME = "oc-box-history-sync"

const MAX_FILE = 4096
const MAX_PID = 0x7fffffff
const MAX_COUNT = 99999
const PROC_SUPER_MAGIC = 0x9fa0
const TMPFS_MAGIC = 0x01021994

const STATES = new Set(["starting", "syncing", "synced", "paused", "deferred", "error"])
const REASONS = new Set(["active", "host-service", "lock-busy", "quit-sync", "error"])
const FIELDS = new Set([
  "version",
  "generation",
  "writer",
  "state",
  "reason",
  "synced",
  "total",
  "pending",
  "busy",
  "percent",
  "updated_at",
])

function object(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value)
}

function validCount(value) {
  return Number.isInteger(value) && value >= 0 && value <= MAX_COUNT
}

function validWriter(writer) {
  return object(writer) && Object.keys(writer).length === 2 &&
    Number.isInteger(writer.pid) && writer.pid > 0 && writer.pid <= MAX_PID &&
    Number.isSafeInteger(writer.start_ticks) && writer.start_ticks > 0
}

function parseStatus(raw, now) {
  if (!Number.isFinite(now)) return
  const data = JSON.parse(raw)
  if (!object(data) || data.version !== 1 ||
      Object.keys(data).length !== FIELDS.size ||
      !Object.keys(data).every(key => FIELDS.has(key)) ||
      typeof data.generation !== "string" || !/^[0-9a-f]{32}$/.test(data.generation) ||
      !validWriter(data.writer) ||
      typeof data.state !== "string" || !STATES.has(data.state) ||
      (data.reason !== null && (typeof data.reason !== "string" || !REASONS.has(data.reason))) ||
      !validCount(data.synced) || !validCount(data.total) ||
      !validCount(data.pending) || !validCount(data.busy) ||
      !Number.isInteger(data.percent) || data.percent < 0 || data.percent > 100 ||
      typeof data.updated_at !== "number" || !Number.isFinite(data.updated_at) ||
      data.updated_at <= 0 ||
      now - data.updated_at > FRESH_SECONDS ||
      data.updated_at - now > 1) return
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
    info.size > 0n && info.size <= BigInt(MAX_FILE)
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
  const processDir = open(beneath(proc, String(writer.pid)), directoryFlags)
  const processInfo = fstatSync(processDir, { bigint: true })
  if (processInfo.uid !== owner || processInfo.dev !== fstatSync(proc, { bigint: true }).dev) return false
  const file = open(beneath(processDir, "stat"), readFlags)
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

export function readStatus(now = Date.now() / 1000, devDirectory = "/dev", dirName = DEFAULT_DIR_NAME) {
  const { O_RDONLY, O_NOFOLLOW, O_DIRECTORY, O_NONBLOCK } = constants
  if (!O_NOFOLLOW || !O_DIRECTORY || !O_NONBLOCK || typeof process.geteuid !== "function") return
  if (typeof devDirectory !== "string" || !devDirectory) return
  if (typeof dirName !== "string" || !/^[A-Za-z0-9._-]+$/.test(dirName) || dirName === "." || dirName === "..") return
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
    if (devDirectory === "/dev" && statfsSync(`/proc/self/fd/${shm}`).type !== TMPFS_MAGIC) return
    const shmInfo = fstatSync(shm, { bigint: true })
    const parentPath = beneath(shm, dirName)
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

export function formatSidebarStatus(status, options = {}) {
  const liveEnabled = options?.liveEnabled !== false
  if (!liveEnabled) {
    return {
      icon: "○",
      label: "Off",
      detail: "syncs on Quit",
      tone: "muted",
      percent: null,
    }
  }
  if (!object(status) || typeof status.state !== "string") return null

  const total = validCount(status.total) ? status.total : 0
  const synced = validCount(status.synced) ? status.synced : 0
  const percent = Number.isInteger(status.percent) && status.percent >= 0 && status.percent <= 100
    ? status.percent
    : 0
  const counts = total > 0 ? `${synced}/${total}` : null

  switch (status.state) {
    case "synced":
      return {
        icon: "●",
        label: "Synced",
        detail: counts ?? "",
        tone: "success",
        percent: 100,
      }
    case "syncing":
      return {
        icon: "◐",
        label: "Syncing",
        detail: counts ?? "",
        tone: "info",
        percent,
      }
    case "paused": {
      const busy = validCount(status.busy) ? status.busy : 0
      const pending = validCount(status.pending) ? status.pending : 0
      const activeTag = busy > 0 ? `${busy} active` : "active"
      if (pending > 0) {
        return {
          icon: "◐",
          label: "Waiting",
          detail: counts ? `${counts} (${activeTag})` : activeTag,
          tone: "info",
          percent: counts ? percent : null,
        }
      }
      return {
        icon: "●",
        label: "Synced",
        detail: counts ? `${counts} (${activeTag})` : activeTag,
        tone: "success",
        percent: counts ? percent : null,
      }
    }
    case "deferred": {
      const why =
        status.reason === "host-service"
          ? "host service"
          : status.reason === "quit-sync"
            ? "on exit"
            : "busy"
      return {
        icon: "◌",
        label: "Deferred",
        detail: counts ? `${counts} · ${why}` : why,
        tone: "warning",
        percent: counts ? percent : null,
      }
    }
    case "starting":
      return {
        icon: "◌",
        label: "Starting",
        detail: "checking...",
        tone: "muted",
        percent: null,
      }
    case "error":
      return {
        icon: "!",
        label: "Retry pending",
        detail: counts ?? "waiting",
        tone: "warning",
        percent: counts ? percent : null,
      }
    default:
      return null
  }
}

export function progressBar(percent, width = 10) {
  if (!Number.isInteger(percent) || percent < 0 || percent > 100) return ""
  if (!Number.isInteger(width) || width <= 0 || width > 100) return ""
  let filled
  if (percent === 0) filled = 0
  else if (percent === 100) filled = width
  else filled = Math.min(width - 1, Math.round((percent * width) / 100))
  return "█".repeat(filled) + "░".repeat(width - filled)
}

export function collapsedSummary(view) {
  if (!object(view) || typeof view.label !== "string" || !view.label) return ""
  if (view.tone === "warning") return view.label
  if (Number.isInteger(view.percent) && view.percent >= 0 && view.percent <= 100) {
    return `${view.percent}%`
  }
  return view.label
}

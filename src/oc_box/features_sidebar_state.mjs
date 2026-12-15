const MAX_ENV_BYTES = 1024

export const FEATURE_ORDER = Object.freeze([
  "host_drop",
  "host_clipboard",
  "host_file_open",
  "image_preview",
  "live_history_sync",
  "activity_timeline",
  "inline_timestamps",
])

const FEATURE_LABELS = Object.freeze({
  host_drop: "Host drop",
  host_clipboard: "Clipboard",
  host_file_open: "Host file open",
  image_preview: "Image preview",
  live_history_sync: "Live sync",
  activity_timeline: "Activity timeline",
  inline_timestamps: "Inline timestamps",
})

const ALLOWED_STATES = Object.freeze({
  host_drop: new Set(["active", "skipped", "off"]),
  host_clipboard: new Set(["active", "active_strict", "skipped", "off"]),
  host_file_open: new Set(["armed", "active", "skipped", "unavailable", "off"]),
  image_preview: new Set(["active", "next_owner", "off"]),
  live_history_sync: new Set(["active", "skipped", "standalone", "off"]),
  activity_timeline: new Set(["armed", "active", "unavailable", "owner_only", "off"]),
  inline_timestamps: new Set(["armed", "active", "unavailable", "owner_only", "off"]),
})

const ROLES = new Set(["owner", "client"])
const SHORT_VERSION_RE = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/
const RUNTIME_HOOK_KEYS = new Set([
  "host_file_open",
  "activity_timeline",
  "inline_timestamps",
])
const RUNTIME_OVERRIDE_STATES = new Set(["active", "unavailable"])

const STATE_VIEW = Object.freeze({
  active: Object.freeze({
    icon: "●",
    statusText: "Active",
    iconTone: "success",
    statusTone: "muted",
    group: 0,
  }),
  active_strict: Object.freeze({
    icon: "●",
    statusText: "Active · strict",
    iconTone: "success",
    statusTone: "muted",
    group: 0,
  }),
  loading: Object.freeze({
    icon: "◌",
    statusText: "Loading",
    iconTone: "muted",
    statusTone: "muted",
    group: 0,
  }),
  skipped: Object.freeze({
    icon: "●",
    statusText: "Skipped",
    iconTone: "warning",
    statusTone: "muted",
    group: 1,
  }),
  unavailable: Object.freeze({
    icon: "●",
    statusText: "Unavailable",
    iconTone: "warning",
    statusTone: "warning",
    group: 1,
  }),
  owner_only: Object.freeze({
    icon: "●",
    statusText: "Owner only",
    iconTone: "warning",
    statusTone: "muted",
    group: 1,
  }),
  next_owner: Object.freeze({
    icon: "●",
    statusText: "Next launch",
    iconTone: "warning",
    statusTone: "muted",
    group: 1,
  }),
  standalone: Object.freeze({
    icon: "●",
    statusText: "Local only",
    iconTone: "muted",
    statusTone: "muted",
    group: 1,
  }),
  off: Object.freeze({
    icon: "○",
    statusText: "Off",
    iconTone: "muted",
    statusTone: "muted",
    group: 2,
  }),
})

function plainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value)
}

export function parseFeaturesEnv(raw, envFlags = {}) {
  if (typeof raw !== "string" || !raw) return null
  if (Buffer.byteLength(raw, "utf8") > MAX_ENV_BYTES) return null
  let parsed
  try {
    parsed = JSON.parse(raw)
  } catch {
    return null
  }
  if (!plainObject(parsed)) return null
  const topKeys = Object.keys(parsed)
  const hasVersion = Object.prototype.hasOwnProperty.call(parsed, "version")
  const expectedTopKeys = hasVersion ? 4 : 3
  if (
    topKeys.length !== expectedTopKeys ||
    parsed.v !== 1 ||
    !ROLES.has(parsed.role)
  ) {
    return null
  }
  let version = null
  if (hasVersion) {
    if (typeof parsed.version !== "string" || !SHORT_VERSION_RE.test(parsed.version)) {
      return null
    }
    version = parsed.version
  }
  if (!plainObject(parsed.features)) return null
  const featureKeys = Object.keys(parsed.features)
  if (featureKeys.length !== FEATURE_ORDER.length) return null
  const features = {}
  for (const key of FEATURE_ORDER) {
    const allowed = ALLOWED_STATES[key]
    const value = parsed.features[key]
    if (typeof value !== "string" || !allowed.has(value)) return null
    features[key] = value
  }
  const flags = plainObject(envFlags) ? envFlags : {}
  if (features.host_file_open === "armed" && !flags.filePreviewRoots) {
    features.host_file_open = "unavailable"
  }
  if (features.activity_timeline === "armed" && !flags.activityTimeline) {
    features.activity_timeline = "unavailable"
  }
  if (features.inline_timestamps === "armed" && !flags.inlineTimestamps) {
    features.inline_timestamps = "unavailable"
  }
  return Object.freeze({
    v: 1,
    role: parsed.role,
    ...(version ? { version } : {}),
    features: Object.freeze(features),
  })
}

export function buildFeatureRows(snapshot, runtimeOverrides = {}) {
  if (!plainObject(snapshot) || !plainObject(snapshot.features)) return []
  const overrides = plainObject(runtimeOverrides) ? runtimeOverrides : {}
  const groups = [[], [], []]
  for (const key of FEATURE_ORDER) {
    let state = snapshot.features[key]
    if (typeof state !== "string") continue
    if (RUNTIME_HOOK_KEYS.has(key) && state === "armed") {
      const override = overrides[key]
      state = RUNTIME_OVERRIDE_STATES.has(override) ? override : "loading"
    }
    const spec = STATE_VIEW[state]
    if (!spec) continue
    groups[spec.group].push({
      id: key,
      label: FEATURE_LABELS[key],
      state,
      icon: spec.icon,
      statusText: spec.statusText,
      iconTone: spec.iconTone,
      statusTone: spec.statusTone,
    })
  }
  return [...groups[0], ...groups[1], ...groups[2]]
}

export function collapsedSummary(rows) {
  if (!Array.isArray(rows) || rows.length === 0) return ""
  let active = 0
  let skipped = 0
  for (const row of rows) {
    if (!plainObject(row)) continue
    if (row.state === "active" || row.state === "active_strict") {
      active += 1
    } else if (
      row.state === "skipped" ||
      row.state === "unavailable" ||
      row.state === "owner_only" ||
      row.state === "next_owner"
    ) {
      skipped += 1
    }
  }
  return skipped > 0 ? `${active} active, ${skipped} skipped` : `${active} active`
}

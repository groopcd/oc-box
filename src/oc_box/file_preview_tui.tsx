import { spawn } from "node:child_process"
import { fileURLToPath } from "node:url"
import { createEffect, onCleanup } from "solid-js"

const MAX_TEXT = 256 * 1024
const MAX_PNG = 5 * 1024 * 1024
const MAX_FRAME = 17 * 1024
const CONTROLS = /[\p{Cc}\p{Cf}\p{Cs}]/u
const GRANT_PREFIX = "\x1b]778;oc-box-click:v1:"
const GRANT = /^\x1b\]778;oc-box-click:v1:([0-9a-f]{32}):([1-9][0-9]{0,4}):([1-9][0-9]{0,4})(?:\x07|\x1b\\)$/
const HELPER = fileURLToPath(new URL("./file_preview_io.py", import.meta.url))

// The text types Studio offers to open, kept equal to its list. They arrive as
// plain text copies and are never run.
const TEXT_EXTENSIONS = new Set([
  ".astro", ".bash", ".c", ".cc", ".cfg", ".cjs", ".cmake", ".conf", ".cpp", ".css", ".csv",
  ".diff", ".dockerfile", ".dockerignore", ".editorconfig", ".fish", ".gitattributes",
  ".gitignore", ".go", ".gql", ".graphql", ".h", ".hcl", ".hpp", ".ini", ".java", ".js",
  ".json", ".jsonc", ".jsx", ".kt", ".less", ".log", ".lua", ".makefile", ".mdx", ".mjs", ".mk",
  ".nix", ".patch", ".php", ".proto", ".py", ".pyi", ".r", ".rb", ".rs", ".rst", ".scss",
  ".service", ".sh", ".socket", ".sql", ".svelte", ".svg", ".tex", ".texi", ".tf", ".timer",
  ".toml", ".ts", ".tsv", ".tsx", ".txt", ".vue", ".xml", ".yaml", ".yml", ".zsh",
])
const TEXT_NAMES = new Set([
  "authors", "brewfile", "changelog", "cmakelists.txt", "containerfile", "contributors",
  "copying", "dockerfile", "gnumakefile", "justfile", "license", "makefile", "notice",
  "procfile", "readme",
])

function openKind(path) {
  const name = path.slice(path.lastIndexOf("/") + 1).toLowerCase()
  const dot = name.lastIndexOf(".")
  const extension = dot > 0 ? name.slice(dot) : ""
  if (extension === ".png") return "png"
  if (extension === ".md" || extension === ".markdown") return "md"
  if (extension === ".html" || extension === ".htm") return "html"
  if (extension === ".txt") return "txt"
  if (TEXT_EXTENSIONS.has(extension) || TEXT_NAMES.has(name)) return "source"
}

function cleanPath(path) {
  return typeof path === "string" && path.startsWith("/") &&
    Buffer.byteLength(path) < 4096 && !CONTROLS.test(path) &&
    path.slice(1).split("/").every((part) => part && part !== "." && part !== "..")
}

function targetPath(target, directory, mounts) {
  if (typeof target !== "string" || !target || CONTROLS.test(target) ||
      Buffer.byteLength(target) > 12 * 1024) return
  const file = /^file:\/\/(?:localhost)?(\/[^?#]*)(?:#[^?]*)?$/i.exec(target)
  if (!file && (/^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith("//"))) return
  let path = decodeURIComponent(file ? file[1] : target.split(/[?#]/, 1)[0])
  if (!path || path.includes("\\") ||
      (!file && !target.startsWith("/") &&
        (path.startsWith("/") || /^[a-z][a-z0-9+.-]*:/i.test(path)))) return
  if (!path.startsWith("/")) {
    if (path.startsWith("./")) path = path.slice(2)
    if (!cleanPath(directory)) return
    path = `${directory}/${path}`
  }
  if (!cleanPath(path) || /^\/(?:proc|sys|dev|run)(?:\/|$)/.test(path)) return
  if (Buffer.byteLength(JSON.stringify({ path, ...mounts })) > MAX_FRAME) return
  const kind = openKind(path)
  if (kind !== "source") return kind ? { path, kind } : undefined
  // Source and data files often hold sign-ins, so they open from the project
  // only, which is all Studio reads.
  const project = mounts.roots?.[0]
  return project && path.startsWith(`${project}/`) ? { path, kind: "txt" } : undefined
}

function snapshot(path, kind, mounts, signal) {
  return new Promise<Buffer>((resolve, reject) => {
    if (signal.aborted) return reject(new Error("snapshot-cancelled"))
    const chunks: Buffer[] = []
    let size = 0
    let failed = false
    const png = kind === "png"
    const child = spawn("/usr/bin/python3", ["-I", "-S", "-B", HELPER, ...(png ? ["--png"] : [])], {
      cwd: "/", env: { PATH: "/usr/bin:/bin", LANG: "C.UTF-8" },
      stdio: ["pipe", "pipe", "ignore"],
    })
    const stop = () => {
      failed = true
      chunks.length = 0
      child.stdin.destroy()
      child.stdout.destroy()
      child.kill("SIGKILL")
    }
    signal.addEventListener("abort", stop, { once: true })
    const timer = setTimeout(stop, png ? 14000 : 4500)
    child.on("error", () => { failed = true })
    child.stdin.on("error", stop)
    child.stdout.on("error", stop)
    child.stdout.on("data", (chunk: Buffer) => {
      if (failed) return
      size += chunk.length
      if (size > (png ? MAX_PNG : MAX_TEXT)) return stop()
      chunks.push(chunk)
    })
    child.once("close", (code) => {
      clearTimeout(timer)
      signal.removeEventListener("abort", stop)
      if (code !== 0 || failed || signal.aborted || !size) return reject(new Error("snapshot-refused"))
      resolve(Buffer.concat(chunks))
    })
    child.stdin.end(JSON.stringify({ path, ...mounts }))
  })
}

function messageID(target) {
  let id
  let markdown = false
  for (let node = target, depth = 0; node && depth < 32; node = node.parent, depth++) {
    if (node.id === "session-pane") return markdown ? id : undefined
    if (typeof node.id !== "string") continue
    if (/^markdown-\d+$/.test(node.id)) markdown = true
    const message = /^(msg_[A-Za-z0-9_-]{1,124})$/.exec(node.id) ??
      /^session-part:(msg_[A-Za-z0-9_-]{1,124}):text:\d{1,10}$/.exec(node.id)
    if (message) {
      if (id) return
      id = message[1]
    }
  }
}

async function transfer(id, kind, bytes, current) {
  const send = (frame: string) => new Promise<void>((resolve, reject) =>
    process.stdout.write(`\x1b]778;oc-box-open:v1:${id}:${frame}\x07`, (error) =>
      error ? reject(error) : resolve()))
  if (!current()) return
  await send(`begin:${kind}:${bytes.length}`)
  for (let index = 0; index < bytes.length; index += 4096) {
    if (!current()) return
    await send(`data:${bytes.subarray(index, index + 4096).toString("base64")}`)
  }
  if (current()) await send("end")
}

export function install(context) {
  const mounts = JSON.parse(process.env.OC_BOX_FILE_PREVIEW_ROOTS ?? "{}")
  const { roots, identities } = mounts
  const altClick = process.env.OC_BOX_FILE_PREVIEW_ALT_CLICK === "1"
  if (!Array.isArray(roots) || roots.length !== 2 || roots[0] === roots[1] ||
      !roots.every(cleanPath) || !Array.isArray(identities) || identities.length !== 2 ||
      !identities.every((pair) => Array.isArray(pair) && pair.length === 2 &&
        pair.every((value) => typeof value === "string" && /^[0-9]{1,20}$/.test(value)))) {
    throw new Error("file-open-mounts")
  }
  const { renderer } = context
  const root = renderer?.root
  const original = root?.processMouseEvent
  if (typeof original !== "function" || typeof renderer.getLinkAt !== "function" ||
      typeof renderer.prependInputHandler !== "function" || typeof renderer.removeInputHandler !== "function" ||
      typeof renderer.on !== "function" || typeof renderer.off !== "function" ||
      typeof context.ui?.slot !== "function" || typeof context.ui?.router?.current !== "function" ||
      typeof context.ui?.toast?.show !== "function" ||
      typeof context.data?.session?.get !== "function" ||
      typeof context.data?.session?.message?.get !== "function") {
    throw new Error("file-open-hook")
  }
  let pressed
  let clicked
  let pending: AbortController | undefined
  let closed = false
  let generation = 0

  function activeSession() {
    const route = context.ui.router.current()
    return route.type === "session" ? route.sessionID : undefined
  }
  function invalidate() {
    generation++
    pressed = clicked = undefined
    pending?.abort()
  }
  async function open(id, item) {
    if (pending) return
    const controller = pending = new AbortController()
    const current = () => !closed && !controller.signal.aborted &&
      item.generation === generation && item.session === activeSession()
    try {
      const bytes = await snapshot(item.path, item.kind, mounts, controller.signal)
      await transfer(id, item.kind, bytes, current)
    } catch {
      if (current()) context.ui.toast.show({
        message: "Host file open refused: the workspace file is not a supported safe snapshot.",
        variant: "warning",
      })
    } finally {
      if (pending === controller) pending = undefined
    }
  }

  function handle(event) {
    clicked = undefined
    if (["drag", "drag-end", "scroll"].includes(event.type) ||
        (event.type === "move" && pressed && (pressed.x !== event.x || pressed.y !== event.y))) {
      pressed = undefined
    }
    if (!["up", "down"].includes(event.type) || event.button !== 0) return
    const before = pressed
    pressed = undefined
    const { ctrl, alt, shift } = event.modifiers
    const matchedModifier = altClick ? alt && !ctrl : ctrl && !alt
    if (event.defaultPrevented || shift || !matchedModifier) return
    const session = activeSession()
    const id = messageID(event.target)
    if (!session || !id || context.data.session.message.get(session, id)?.type !== "assistant") return
    const href = renderer.getLinkAt(event.x, event.y)
    const item = targetPath(href, context.data.session.get(session)?.location?.directory, mounts)
    if (!item) return
    const matchedPress = event.type === "up" && before?.session === session &&
      before.id === id && before.href === href && before.node === event.target &&
      before.generation === generation && before.x === event.x &&
      before.y === event.y && before.path === item.path
    // OpenTUI labels even stationary non-Ctrl clicks on selectable text as
    // selection drags. In Alt mode require the exact matching native press;
    // movement clears that press and separately cancels the host's grant.
    if (event.isDragging && !(altClick && matchedPress)) {
      if (event.type === "up") clicked = { retry: true, session, generation, x: event.x, y: event.y }
      return
    }
    if (event.type === "down") {
      pressed = { ...item, session, id, href, generation, node: event.target, x: event.x, y: event.y }
      return
    }
    if (matchedPress) clicked = before
  }
  const wrapped = function (event) {
    if (!closed) {
      try { handle(event) } catch { pressed = clicked = undefined }
    }
    return original.call(this, event)
  }
  function input(sequence) {
    if (!sequence.startsWith(GRANT_PREFIX)) return false
    const match = GRANT.exec(sequence)
    const item = clicked
    clicked = undefined
    if (match && item && item.generation === generation &&
        Number(match[2]) === item.x + 1 && Number(match[3]) === item.y + 1) {
      if (item.retry) {
        try {
          if (item.session === activeSession()) context.ui.toast.show({
            message: `Host file open refused: the native TUI is still handling a drag. Clear the selection and ${altClick ? "Alt" : "Ctrl"}-click the link again.`,
            variant: "warning",
          })
        } catch { /* The warning never substitutes for an accepted native click. */ }
      } else {
        void open(match[1], item)
      }
    }
    return true
  }
  const undo: Array<() => void> = []
  function dispose() {
    closed = true
    invalidate()
    while (undo.length) {
      try { undo.pop()?.() } catch { /* Continue restoring the other hooks. */ }
    }
  }
  try {
    undo.push(() => {
      if (root.processMouseEvent === wrapped) root.processMouseEvent = original
    })
    root.processMouseEvent = wrapped
    if (root.processMouseEvent !== wrapped) throw new Error("file-open-hook")
    undo.push(() => renderer.removeInputHandler(input))
    renderer.prependInputHandler(input)
    undo.push(() => renderer.off("blur", invalidate))
    renderer.on("blur", invalidate)
    undo.push(context.ui.slot({
      append: "app",
      render: () => {
        createEffect(() => {
          const session = activeSession()
          if (session) context.data.session.get(session)?.location?.directory
          invalidate()
        })
        onCleanup(invalidate)
        return null
      },
    }))
  } catch (error) {
    dispose()
    throw error
  }
  return dispose
}

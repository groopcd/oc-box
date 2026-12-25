// Pure screen rules: how untrusted text is shown and when an approval is armed.
// No OpenCode imports, so these run under `node --test`.

export const ARM_MS = 1000 // after the whole text was seen
export const DWELL_MS = 150 // how long a page must stay up before it counts

const MARK = "\u27e6"
const UNREADABLE = /[\p{C}\p{Z}\p{Default_Ignorable_Code_Point}\u2800\uFFFC\u{16FE4}\u{1D159}]/u
const RIGHT_TO_LEFT = /[\p{Script=Arabic}\p{Script=Hebrew}\p{Script=Syriac}\p{Script=Thaana}\p{Script=Nko}\p{Script=Adlam}]/u

// The host already escapes what it sends (factory_text.visible); this is a second
// pass that changes nothing in text escaped there.
export function visible(text, { prose = false } = {}) {
  let out = ""
  for (const char of String(text).replaceAll("\t", "    ")) {
    const readable = char === "\n" || char === " " ||
      (!UNREADABLE.test(char) && (prose || !RIGHT_TO_LEFT.test(char)))
    out += readable && char !== "\r"
      ? char
      : `${MARK}U+${char.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}\u27e7`
  }
  return out
}

// Anything beyond ASCII counts as two cells: wrapping early is safe, late is not.
const cells = (char) => (char.codePointAt(0) < 0x80 ? 1 : 2)

function kindOf(line, diff) {
  if (!diff) return "text"
  if (/^(diff |index |--- |\+\+\+ |@@)/.test(line)) return "meta"
  if (line.startsWith("+")) return "add"
  if (line.startsWith("-")) return "del"
  return "text"
}

// Every row fits `width` cells, so the screen never clips or re-wraps one.
export function wrapRows(text, width, { diff = false, prose = false } = {}) {
  const rows = []
  const limit = Math.max(8, width)
  for (const line of visible(text, { prose }).split("\n")) {
    const kind = kindOf(line, diff)
    let row = ""
    let used = 0
    for (const char of line) {
      if (used + cells(char) > limit) {
        rows.push({ text: row, kind })
        row = "\u21b3 "
        used = 3
      }
      row += char
      used += cells(char)
    }
    rows.push({ text: row, kind })
  }
  return rows
}

// Rows 0..high-1 have been on screen. A jump past unseen rows adds nothing.
export function cover(high, top, height, total) {
  if (height <= 0 || top > high) return high
  return Math.min(total, Math.max(high, top + height))
}

export function armed(seenAt, now) {
  return seenAt !== null && now - seenAt >= ARM_MS
}

// What one approval is bound to. A changed plan or result makes another key.
export function bindingKey(kind, run, extra = "") {
  if (kind === "plan") return `plan:${run.id}:${run.plan?.revision}`
  if (kind === "result") return `result:${run.id}:${run.result?.head}`
  return `${kind}:${run.id}:${extra}`
}

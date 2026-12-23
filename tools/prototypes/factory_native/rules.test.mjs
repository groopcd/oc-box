// node --test tools/prototypes/factory_native/rules.test.mjs
import assert from "node:assert/strict"
import { test } from "node:test"
import { armed, ARM_MS, bindingKey, cover, visible, wrapRows } from "./rules.mjs"

test("invisible, control and right-to-left characters are written out", () => {
  assert.equal(visible("a\u202eb\u200bc\u00a0d\u3164"), "a⟦U+202E⟧b⟦U+200B⟧c⟦U+00A0⟧d⟦U+3164⟧")
  assert.equal(visible("\x1b[2J\r\x07"), "⟦U+001B⟧[2J⟦U+000D⟧⟦U+0007⟧")
  assert.equal(visible("שלום"), "⟦U+05E9⟧⟦U+05DC⟧⟦U+05D5⟧⟦U+05DD⟧")
  assert.equal(visible("שלום", { prose: true }), "שלום")
  const shown = visible("x\u200by")
  assert.equal(visible(shown), shown)
})

test("rows never exceed the width and lose nothing", () => {
  const line = `+${"abcdefghij".repeat(30)}${"漢".repeat(30)}`
  const rows = wrapRows(line, 40, { diff: true })
  const width = (text) => [...text].reduce((sum, char) => sum + (char.codePointAt(0) < 0x80 ? 1 : 2), 0)
  // The continuation mark is not ASCII, so it is counted as two cells here.
  assert.ok(rows.every((row) => width(row.text) <= 40))
  assert.equal(rows.map((row, i) => (i ? row.text.slice(2) : row.text)).join(""), line)
  assert.ok(rows.every((row) => row.kind === "add"))
})

test("only rows that followed on from seen ones count", () => {
  assert.equal(cover(0, 0, 20, 100), 20)
  assert.equal(cover(20, 80, 20, 100), 20) // jumped to the end
  assert.equal(cover(20, 19, 20, 100), 39)
  assert.equal(cover(39, 0, 20, 100), 39) // going back keeps what was seen
  assert.equal(cover(0, 0, 0, 100), 0) // nothing was drawn
  assert.equal(cover(90, 85, 20, 100), 100)
})

test("approval needs the delay after the last row", () => {
  assert.equal(armed(null, 10_000), false)
  assert.equal(armed(5000, 5000 + ARM_MS - 1), false)
  assert.equal(armed(5000, 5000 + ARM_MS), true)
})

test("a new plan revision or result head is another approval", () => {
  const run = { id: "F-1", plan: { revision: 1 }, result: { head: "aa" } }
  assert.notEqual(bindingKey("plan", run), bindingKey("plan", { ...run, plan: { revision: 2 } }))
  assert.notEqual(bindingKey("result", run), bindingKey("result", { ...run, result: { head: "bb" } }))
})

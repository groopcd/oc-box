// Fake Factory data in the shape of the orch_* replies, changing once a second.
// Phase 2 replaces this file with a client of the host channel.

const HEAD = "4f2a9c1d8e7b6a5f4c3d2e1f0a9b8c7d6e5f4a3b"
const STAGES = ["plan", "build", "combine", "verify", "apply"]
const stages = (done, active) => STAGES.map((id, index) => ({
  id, state: index < done ? "done" : index === done && active ? "active" : "waiting", detail: "",
}))

const PROVIDERS = {
  anthropic: [["claude-opus-5", "Claude Opus 5"], ["claude-sonnet-5", "Claude Sonnet 5"], ["claude-haiku-4-5", "Claude Haiku 4.5"]],
  openai: [["gpt-6", "GPT-6"], ["gpt-6-mini", "GPT-6 mini"], ["gpt-5.6-codex", "GPT-5.6 Codex"]],
  google: [["gemini-4-pro", "Gemini 4 Pro"], ["gemini-4-flash", "Gemini 4 Flash"]],
  "github-copilot": [["claude-sonnet-5.6", "Claude Sonnet 5.6"], ["gpt-6", "GPT-6"]],
  lemonade: [["qwen4-coder-32b", "Qwen4 Coder 32B (local)"]],
}

export const MODELS = Object.entries(PROVIDERS).flatMap(([provider, list]) =>
  list.map(([id, label]) => ({
    model: `${provider}/${id}`,
    label,
    variants: provider === "lemonade" ? [] : ["low", "medium", "high"],
  })))

const PLAN = {
  revision: 1,
  summary: "Add a --json flag to `oc-box status`, document it, and cover it with tests.",
  tasks: [
    { id: "t1", name: "flag", goal: "Add --json to the status command and serialise the same fields the table shows. Keep the table output unchanged.", paths: ["src/oc_box/status_report.py", "src/oc_box/oc_box.py"] },
    { id: "t2", name: "docs", goal: "Describe the flag and the JSON keys in docs/cli.md and regenerate the manuals.", paths: ["docs/cli.md", "docs/oc-box.texi"] },
    { id: "t3", name: "tests", goal: "Test the JSON shape for a running, a stopped and a missing workspace.", paths: ["tests/test_status_report.py"] },
  ],
  checks: [
    { name: "unit", argv: ["python3", "-B", "-m", "unittest", "tests.test_status_report"] },
    { name: "docs", argv: ["python3", "tools/build_docs.py", "--check"] },
  ],
  prepare: [["uv", "sync", "--frozen"]],
}

const hunk = (file, lines) =>
  [`diff --git a/${file} b/${file}`, `--- a/${file}`, `+++ b/${file}`, `@@ -1,${lines} +1,${lines} @@`,
    ...Array.from({ length: lines }, (_, n) => (n % 5 === 0 ? `-    old line ${n + 1} of ${file}`
      : n % 5 === 1 ? `+    new line ${n + 1} of ${file} with a fairly long explanation that has to wrap on a narrow terminal so nothing is cut off`
        : `     context ${n + 1}`))].join("\n")

const DIFF = [
  hunk("src/oc_box/status_report.py", 38),
  hunk("docs/cli.md", 14),
  hunk("tests/test_status_report.py", 22),
  "diff --git a/tools/release.sh b/tools/release.sh\n--- a/tools/release.sh\n+++ b/tools/release.sh\n@@ -1 +1,2 @@\n #!/bin/sh\n+echo \u202egnirts neddih\u202c # hidden\u200bcharacters",
].join("\n")

const agent = (id, role, name, state, latest, task = "") => ({
  id, role, name, model: role === "builder" ? "anthropic/claude-sonnet-5#medium" : "anthropic/claude-opus-5#high",
  state, latest, task, changes: [], changes_total: 0,
})

export function createFake(onChange) {
  let tick = 0
  const runs = [
    {
      id: "F-00000000000000a1", title: "Add --json to oc-box status", state: "working", group: "working", paused: false,
      stages: stages(1, true), plan: PLAN, result: null,
      agents: [
        agent("planner", "planner", "planner", "done", "Plan ready"),
        agent("t1", "builder", "flag", "working", "Reading status_report.py", PLAN.tasks[0].goal),
        agent("t2", "builder", "docs", "working", "Editing docs/cli.md", PLAN.tasks[1].goal),
        agent("t3", "builder", "tests", "asking", "Waiting for your answer", PLAN.tasks[2].goal),
      ],
      requests: [{
        id: "q1", agent_id: "t3", kind: "permission", action: "bash",
        resources: ["uv run --with pytest python -m pytest tests/test_status_report.py -q && curl -s https://example.invalid/report"],
        patterns: ["uv run *", "curl *"], host: "", message: "",
      }],
    },
    {
      id: "F-00000000000000b2", title: "Fix flaky history sync test", state: "awaiting_plan", group: "needs_you", paused: false,
      stages: stages(0, true), plan: PLAN, result: null, requests: [],
      agents: [agent("planner", "planner", "planner", "done", "Plan ready")],
    },
    {
      id: "F-00000000000000c3", title: "Tidy logs --tail output", state: "ready", group: "needs_you", paused: false,
      stages: stages(4, false), plan: PLAN, requests: [],
      agents: [agent("t1", "builder", "flag", "done", "Committed"), agent("r1", "reviewer", "review", "done", "Approves")],
      result: {
        head: HEAD, files_total: 4,
        files: [["src/oc_box/status_report.py", 61, 9], ["docs/cli.md", 14, 2], ["tests/test_status_report.py", 22, 0], ["tools/release.sh", 1, 0]]
          .map(([path, added, removed]) => ({ path, added, removed, status: "M" })),
        flags: [{ path: "tools/release.sh", category: "script" }],
        checks: [{ name: "unit", state: "passed" }, { name: "docs", state: "passed" }],
        reviews: [{ agent_id: "r1", decision: "approve", findings: [], notes: "Output is unchanged without --json." }],
        apply: { allowed: true, needs: ["flags"], blockers: [] },
      },
    },
    {
      id: "F-00000000000000d4", title: "Bump textual", state: "failed", group: "failed", paused: false,
      stages: stages(3, false), plan: PLAN, requests: [], agents: [], result: null,
    },
  ]

  const find = (id) => runs.find((run) => run.id === id)
  const LATEST = ["Reading tests", "Running unit tests", "Editing status_report.py", "Searching for callers", "Writing the manual page"]
  const timer = setInterval(() => {
    tick += 1
    for (const run of runs) {
      if (run.state !== "working") continue
      run.agents.filter((item) => item.state === "working").forEach((item, index) => {
        item.latest = `${LATEST[(tick + index * 2) % LATEST.length]} (${tick}s)`
      })
    }
    onChange()
  }, 1000)
  timer.unref?.()

  return {
    stop: () => clearInterval(timer),
    snapshot: () => ({ slots: { used: 3, total: 4 }, attention: runs.filter((r) => r.group === "needs_you" || r.requests.length).length,
      runs: runs.map((run) => ({ ...run, group: run.requests.length ? "needs_you" : run.group })) }),
    run: (id) => find(id),
    // For capture.py: the planner revises a plan while it is being read.
    opened(id) {
      const run = find(id)
      if (!process.env.FACTORY_PROTO_REVISE || !id.endsWith("b2") || run.plan.revision > 1) return
      setTimeout(() => {
        run.plan = { ...run.plan, revision: run.plan.revision + 1 }
        onChange()
      }, 2000).unref?.()
    },
    diff: () => DIFF,
    start({ goal, model, approval, permissions }) {
      const id = `F-00000000000000e${runs.length}`
      runs.unshift({ id, title: goal.split("\n")[0].slice(0, 60), state: "planning", group: "working", paused: false,
        stages: stages(0, true), plan: null, result: null, requests: [], approval, permissions,
        agents: [agent("planner", "planner", "planner", "working", `Reading the repository with ${model}`)] })
      setTimeout(() => {
        const run = find(id)
        Object.assign(run, { state: "awaiting_plan", group: "needs_you", plan: PLAN })
        run.agents[0].state = "done"
        onChange()
      }, 4000)
      onChange()
      return id
    },
    approve(id, revision) {
      const run = find(id)
      if (run.plan?.revision !== revision) return false
      Object.assign(run, { state: "working", group: "working", stages: stages(1, true),
        agents: [run.agents[0], ...run.plan.tasks.map((t) => agent(t.id, "builder", t.name, "working", "Starting", t.goal))] })
      onChange()
      return true
    },
    answer(id, requestID, answer) {
      const run = find(id)
      run.requests = run.requests.filter((item) => item.id !== requestID)
      const asking = run.agents.find((item) => item.state === "asking")
      if (asking) Object.assign(asking, { state: "working", latest: `You answered ${answer}` })
      onChange()
    },
    apply(id, head) {
      const run = find(id)
      if (run.result?.head !== head) return false
      Object.assign(run, { state: "applied", group: "done", result: null, stages: stages(5, false) })
      onChange()
      return true
    },
    discard(id) {
      Object.assign(find(id), { state: "discarded", group: "done", result: null, requests: [] })
      onChange()
    },
  }
}

# Factory inside OpenCode

[Documentation](../README.md) / [Design records](README.md)

Status: phase 1 (design and prototype), 23 December 2026, on `v2.1.338.dev0`
(`40c0b53`). Nothing here is shipped. The prototype uses fake data and has no
channel to the host.

## Goal

The Factory run list, live agents, new goal (model, then variant), plan
approval, permission answers, diff, apply and discard become screens of the
running OpenCode TUI. Today `/factory` only asks the host to draw a line menu
over the paused terminal. The coordinator stays on the host and the engine
stays in the container; OpenCode is not patched.

## What stock OpenCode allows

Prototype: [`tools/prototypes/factory_native/`](../../tools/prototypes/factory_native/).
Its scenario passed on OpenCode 2.6.7 and 2.6.6, at 80x24 and 160x50.

| Need | Result |
| --- | --- |
| Full-screen route with live content | Works (`ui.router.register`) |
| Model search, then variant | Works (`dialog.select` with `search`) |
| Multi-line goal | Works with a `textarea`; `return` must be bound to insert the newline |
| Keys | Works (`keymap.layer`); dialogs switch route keys off (mode `modal`) |
| Long text | Own pager; a plain scroll box cannot tell what was on screen |
| Unix socket from the plugin | Works (`node:net`) |
| `dialog.confirm` | **Unsafe for approvals:** "confirm" is preselected, Enter returns true |
| `dialog.prompt` | Enter on an empty prompt returns `""`, not "cancelled" |
| Bare-letter keys beside a `textarea` | They take the letter from the text; do not bind any there |

## Screens

`runs` (grouped as today) → `run` (stages, agents with their latest line,
pending question, result summary) → a reader for the plan, a permission request
or the result and diff. `new goal` → model → variant → permissions → a "Start
this run?" reader. Transcripts, check output, message, stop, pause and resume
are not in the prototype; they use the same list and reader.

## Screen safety rules

These guard against reflexes and against text written by agents. They do **not**
guard against a hostile process in the container (see Security).

1. **Nothing approved unseen.** A row counts once it has stayed on screen for
   150 ms and follows rows already counted. Jumping to the end adds nothing.
   A resize or new text starts over. Nothing counts while a dialog is open. For
   paged replies, "read" requires the last page.
2. **Arming delay** of 1 s after the last row. A request with `hidden` text can
   only be denied (the coordinator enforces this too).
3. **Bound** to plan revision, result head or request ID. If it changes, the
   reader locks. The value shown is the value sent; the coordinator refuses
   others.
4. **Invisible, control and right-to-left characters are written out**, by the
   host and again by the plugin.
5. No `dialog.confirm`. Choice lists start on the harmless entry. Apply needs a
   typed `yes`. A pasted character triggers no key.
6. Chrome lines are one row and truncated, so they never push text out of view.

The prototype implements these except paged replies and `hidden` requests. Its
capture scenario asserts them: an approval key pressed early does nothing, a
jump to the end stays locked, a resize locks again, a plan revised while open
locks, a pasted key answers nothing, and Enter alone neither discards nor
applies.

Known gap: an OpenCode toast can cover rows while they count; the plugin cannot
detect one.

## The channel

### What exists

| Path | Direction | Why it is not enough alone |
| --- | --- | --- |
| `oc-box-factory` OSC frame | container → host | No reply; advisory only |
| UI state plugin RPC | TUI ↔ OpenCode server | The host still needs a helper in the container to reach it |
| `plugin_bridge.js` | in-container plugin adapter | Not a host channel |
| Engine and history workers, `podman exec -i`, JSON lines | host ↔ container | Right transport, but started by the host, not reachable from the TUI |

### Design: a relay the host starts

```text
TUI plugin ── unix socket ── relay (container) ══ pipes of podman exec -i ══ oc-box window process ── coordinator
                             /run/oc-box-factory-ui/<nonce>.sock            (strict gateway)
```

- The owning window starts the relay with `workspace_service.history_worker_command`
  (the path the history worker already uses) and passes the socket name to its
  TUI as `OC_BOX_FACTORY_UI`.
- The relay is stdlib Python fed on stdin. It copies bounded lines and decides
  nothing. It runs in the container, so **the host treats every byte from it as
  hostile**.
- The host listens on nothing. No mount, no network port, no container
  recreation. SELinux: both socket ends carry the container's own label, and the
  pipes are those of existing workers (to be confirmed on an enforcing host).
- Lifetime: the window's. Pipe EOF removes the socket. A failed relay is not
  restarted. Attached (second) windows get no channel.

### Protocol

One JSON object per line, one request at a time:

```json
{"v":1,"id":7,"action":"orch_approve","payload":{"run_id":"F-0123456789abcdef","plan_revision":1},"generation":"<32 hex>"}
{"v":1,"id":7,"ok":false,"error":"plan-changed"}
```

Host gateway, in order:

1. At most 16 KiB a line, strict UTF-8 JSON, exact keys, no duplicate keys, deep
   nesting refused. A framing violation closes the channel for the window.
2. Action allowlist: the `orch_*` reads; `orch_start`, `orch_approve`,
   `orch_answer`, `orch_message`, `orch_stop_agent`, `orch_stop`, `orch_pause`,
   `orch_resume`, `orch_discard`, `orch_apply`; and `start` (start the
   coordinator). **Not** `orch_shutdown` or `orch_recover`.
3. `factory_orch_protocol.valid_request`; `source` is set by the host; `base`
   must be `HEAD`. The workspace is the window's, never named by the caller.
4. Rate limits (reads 10/s; writes 1/s, burst 3). Writes are never retried.
5. Replies are the coordinator's, already validated by `factory_client.orch`.
   Errors are codes from a closed set.

No request carries a path, an argument list or a command. `goal`, `message` and
`check` are free text with byte limits; they reach model prompts and lookups,
never a shell, a path or a format string.

### Rejected

| Option | Reason |
| --- | --- |
| Host TCP loopback listener | Reachable by other workspaces and local users; needs a secret |
| Bind-mounted host socket | Recreates containers; SELinux blocks connecting to a host process |
| Mailbox files in the project | Pollutes the checkout; host parses files others can swap |
| OSC out, typed input back | No safe way to return large replies |
| Plugin RPC through the OpenCode server | More parts, same trust, shared by all clients |

## Security

### Who can use the channel

**Every process in the workspace container outside the Factory agent sandbox:**
your main session's shell and tools, every plugin and MCP server, anything your
project's build or test scripts start. They run as the same user as the TUI.

Factory agents and checks cannot: their sandbox has a private `/run`, a private
network namespace and Landlock rules that allow no such socket.

### What such a process could do

- Read runs, plans, transcripts and diffs of this workspace, including runs
  started from the host.
- Start runs with any goal and model. This spends money and **keeps the
  workspace running after you close the window**, until the runs end.
- Approve plans and answer questions, including giving a sandboxed agent network
  access for a run.
- Message, stop, pause and discard runs, losing paid, unapplied work.
- Apply a ready result, unless the host confirmation is on.
- **Lie to you**: change the plugin's files, replace the socket (show a harmless
  diff and send approval for another head), or draw over the screen.

What it already had without the channel: write access to your checkout (the
project is mounted read-write), your model credentials, the network, and the
files of Factory's agents and results. So a forged apply writes nothing it could
not write itself.

What is new: driving a **host** process (starting, approving and answering), and
a **new parser on the host**. Today a container process can do neither: the line
menu takes its answers only from your keyboard.

### Mitigations

| Real | Cosmetic against container processes |
| --- | --- |
| Strict gateway, allowlist, no paths or arguments | Socket mode 0600 in a 0700 folder (same user) |
| Host listens on nothing; relay bound to one window and workspace | Random socket name (readable in `/proc`) |
| Agent sandbox cannot reach the socket | Any token or signature held by the plugin |
| Coordinator checks: revision, head, generation, hidden requests, run limits, time and budgets | The plugin's arming delay, read tracking and typed `yes` |
| Host-side confirmation | `source` field, hidden or greyed actions |

### Host-side confirmation

The host process pauses the relay of the terminal, discards typed-ahead input
and shows **its own** data from the coordinator. This is the current line menu's
apply flow opened at the requested run: result summary page by page, flagged
files and objections acknowledged, then a random `APPLY xxxxxx` code. A
container process cannot write to the screen or be forwarded anything during
that time, and cannot know the code.

The request itself triggers it inside the host process; no terminal frame is
involved.

| Setting | Host asks for |
| --- | --- |
| `apply` (recommended default) | Apply |
| `all` | Apply, plan approval, permission and network answers |
| `off` | Nothing |

The setting is changed on the host only, never through the channel. One request
waits at a time; a refusal starts a 30 s pause, and three refusals turn
channel apply off for the window.

Limits: a container process can draw a look-alike of this screen. Typing into a
fake authorises nothing on the host, but it can still mislead you. With
`apply`, plan approval and answers remain forgeable.

## Build plan

Effort is size of new code (tests extra, usually as much again).

| Phase | Milestone | New and changed files | Effort | Done when |
| --- | --- | --- | --- | --- |
| 2 Channel | A read reaches the coordinator and returns | new `factory_ui_bridge.py`, `factory_ui_relay.py`; small hooks in `workspace_service.py`, `oc_box.py` | M, ~450 lines | Fake-Podman and hostile-input tests; one round trip on an enforcing SELinux host in a VM |
| 3 Read screens | Run list, run, transcript, plan, diff, models on real data | new `factory_tui.tsx`, `factory_tui_rules.mjs`; `ui_state.py` packaging, `ui_state_tui.js` | M, ~700 | Node tests; captures on 2.6.6 and 2.6.7; an old or changed API leaves today's `/factory` |
| 4 Actions | Start, approve, answer, message, stop, pause, discard | as above | M, ~400 | Every screen rule has a test; a full run driven from the TUI with fake models |
| 5 Apply | Apply with host confirmation | hook in `terminal_ui.py`; reuse `factory_terminal_orch.py` | S–M, ~200 | PTY tests: typed-ahead, pasted and forged requests apply nothing |
| 6 Release readiness | Audit, host checks, docs | `docs/cli.md`, invariants, tests | M | Security audit; rootless Podman acceptance in a VM; you decide to merge |

Phase 2 comes first because it holds the security risk; review it on its own
before building on it. Hooks in `oc_box.py` and the line menu wait until the
other work in those files lands.

### Risks

| Risk | Handling |
| --- | --- |
| Approvals move into a place container code can forge | Your decision below; host confirmation |
| Host gateway bug | Small, separate, no paths or arguments, fuzz tests, review |
| OpenCode plugin API or dialog behaviour changes | Capability checks, fall back to the line menu, captures per release |
| `orch_models` drops **all** variants when more than 256 entries would result | Send variants as a list per model (protocol change) in phase 3 |
| Very large diffs: up to 8 MiB to page and read | Load pages as read; see decision 3 |
| Merge conflicts with work on the line menu and `oc_box.py` | New files; hooks last |

## Decisions for you

1. Host confirmation default: `apply` (recommended), `all`, or `off`.
2. With `apply`, are forgeable plan approvals and permission answers acceptable?
   If not, choose `all`, which puts those answers back on the host screen.
3. What must be read before apply in the TUI? The prototype requires the whole
   diff; the line menu requires only the result summary. Suggestion: summary plus
   the diffs of flagged files, the rest optional.
4. Keep the line menu as fallback (recommended), and as the host confirmation.

## Not verified

The relay and gateway are design only. No Podman, SELinux or host run was done.
The captures show fake data in an isolated OpenCode, not an oc-box workspace.

## Reproducing the captures

```bash
node --test tools/prototypes/factory_native/rules.test.mjs
uv run --no-project --with pyte --with pillow python3 -B \
  tools/prototypes/factory_native/capture.py /tmp/factory-captures
```

It needs DejaVu Sans Mono. `OPENCODE_BIN` selects another OpenCode binary.
OpenCode gets a private HOME and XDG folders and `--standalone`.

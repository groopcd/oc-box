# Factory inside OpenCode

[Documentation](../README.md) / [Design records](README.md)

Status, 25 December 2026: all six phases are built and **passed on a real
host**: design and prototype, host channel, read screens, actions from the
screens, apply through the host's confirmation (`ed30484`), and the channel on by
default with the line menu removed (`4ef1d2f`). Later small fixes and the last
`devel` merges were checked by tests and hosted checks only. First released in
the development build after `v2.1.429.dev0`.

## Decided

1. A host-drawn confirmation for **apply only**. Plan approvals and permission
   answers given inside OpenCode **can be forged by programs in the container**,
   and that is accepted.
2. Before apply the user must have seen the result summary, **the changes to
   the flagged files (their diffs)** and the reviewers' objections; not the whole
   diff. Confirmed: a list of the flagged files, which is what the line menu
   shows, is not enough.
3. Once the native screen works, the old line menu is **removed**, not kept as a
   fallback. See [Removing the line menu](#removing-the-line-menu).
4. The layout of the prototype captures is accepted as a first version.

## Goal

The Factory run list, live agents, new goal (model, then variant), plan
approval, permission answers, diff, apply and discard are screens of the running
OpenCode TUI. Before, `/factory` could only ask the host to draw a line menu over
the paused terminal. The coordinator stays on the host and the engine stays in
the container; OpenCode is not patched.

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

`factory_tui.tsx` draws. What is offered, what counts as read, when a key is
armed and what is sent are in `factory_tui_rules.mjs`, which needs no OpenCode.

`/factory` asks the channel for the run list. The screens open for an
orchestrator that answers within 1.5 s, and also where none runs yet: they say
so, and only `n` (new goal) or `s` start it. Otherwise `/factory` says why in a
fixed message with what to do instead: the channel is off, this OpenCode cannot
load the screens or take the command, an older release's coordinator is running,
or Factory cannot be reached. With the channel variable unset the screens are not
even loaded.

| Screen | Keys |
| --- | --- |
| Runs, grouped by what they need | `↑↓`, `enter`; `n` new goal, `o` models, `c` clear finished runs, `s` start Factory |
| New goal: several lines of text | `ctrl+s`, then model and variant for planner, builders and reviewers, agents at once, plan first or start at once, permissions |
| Run: stages, agents, waiting questions, result summary | Read: `p` `r` `d` `w` `t` `o` `n`. Change: `z` pause or resume, `g` message an agent, `s` stop an agent or the run, `y` apply (asks the host), `x` discard, `X` remove |
| Reader for any of those, loaded page by page | `↑↓`, `space`, `b`, `home`, `end`; `r` reads it anew after it changed |
| Reader of a plan that waits | `a` approve |
| Reader of one question | `o` allow once, `R` allow for this run, `d` deny, with an optional reply |
| Reader of the start and clear screens | `s` start, `c` remove the listed runs |

`esc` goes back. Recovering an unfinished apply is a command on the host, which
the run's screen shows.

Each change is sent once, with the generation of what was read, and is never
resent: without a reply the screen says that it is not confirmed. A change that
was chosen in a list reads the run again first. Stop, discard and remove use a
list that starts on "keep", which typed or pasted text cannot move, and clear a
reader of the listed runs. A finished run that keeps no results is only removed.

## Screen safety rules

These guard against reflexes and against text written by agents. They do **not**
guard against a hostile process in the container (see Security).

1. **Nothing approved unseen.** A row counts once it has stayed on screen for
   150 ms, follows rows already counted and has nothing drawn over the text.
   Jumping to the end adds nothing. New text, or a width that wraps it anew,
   starts over; a change of height alone does not, the rows being the same. For
   paged replies, "read" requires the last page.
2. **Arming delay** of 1 s after the last row. A request that cannot be shown
   whole can only be denied (the coordinator enforces this too). Denying allows
   nothing and needs no reading.
3. **Bound** to plan revision, result head or request ID, and to the
   coordinator's generation. If one changes, the reader locks, and a key that
   acts first reads the run again. The value shown is the value sent; the
   coordinator refuses others. Several resources are numbered, so they cannot
   pass for one.
4. **Invisible, control and right-to-left characters are written out**, by the
   host and again by the plugin.
5. No `dialog.confirm`. Choice lists start on the harmless entry. Apply needs a
   typed `yes`. A pasted character triggers no key.
6. No text wraps by itself. Titles are one row and cut; messages and key lists
   are wrapped by the screen into rows of their own.

**What can cover the text.** Before rows count, the screen compares the
renderer's last drawn frame (`context.renderer.currentRenderBuffer`) with the
rows it means to show: a dialog, a toast from anyone or another add-on's popup
changes characters there. This works with the mouse off, where OpenCode's hit
test finds nothing. Where a release has no such frame, the screens are not
offered. The host's apply confirmation is drawn over the terminal where the
plugin cannot see it: it counts as covering until the host answers, which it
does once its screen is gone and what was typed there is discarded. Without an
answer it counts until the next key reaches the screen, and that key approves
nothing. Not seen: anything drawn outside OpenCode's renderer, such as a
terminal multiplexer's popup.

Tests: `tests/opencode_factory_screens.test.mjs` names the rule in each test;
`tests/smoke_factory_actions.py` tries them in a real TUI. Rule 5's typed `yes`
and code belong to apply, which only the host's screen does.

## The channel

### What exists

| Path | Direction | Why it is not enough alone |
| --- | --- | --- |
| `oc-box-factory` OSC frame (since removed) | container → host | No reply; advisory only |
| UI state plugin RPC | TUI ↔ OpenCode server | The host still needs a helper in the container to reach it |
| `plugin_bridge.js` | in-container plugin adapter | Not a host channel |
| Engine and history workers, `podman exec -i`, JSON lines | host ↔ container | Right transport, but started by the host, not reachable from the TUI |

### A relay the host starts (built)

```text
TUI plugin ── unix socket ── factory_ui_relay ══ pipes of podman exec -i ══ factory_ui_channel ── factory_ui_gateway ── coordinator
                             /run/oc-box-factory-ui/<name>.sock              (owning window)      (checks every line)
```

- On for the owning window that offers `/factory`, unless the host has
  `OC_BOX_FACTORY_CHANNEL` set to anything but `1`. Its TUI gets
  `OC_BOX_FACTORY_UI=<name>`.
- The relay is stdlib Python sent with `history_worker_command`. It copies lines
  and decides nothing; **the host treats every byte from it as hostile**.
- The host listens on nothing and gives it no credential. No mount, no network
  port, no container recreation.
- It lives as long as the window: stdin EOF removes the socket. A channel that
  failed is not restarted. Attached (second) windows get none.

### Protocol

One request per connection, one JSON line each way:

```json
{"v":1,"id":7,"action":"orch_approve","payload":{"run_id":"F-0123456789abcdef","plan_revision":1},"generation":"<32 hex>"}
{"v":1,"id":7,"ok":false,"error":"plan-changed"}
```

| Action | What it does |
| --- | --- |
| `orch_snapshot`, `orch_run`, `orch_models`, `orch_diff`, `orch_output`, `orch_transcript` | Read |
| `orch_start`, `orch_approve`, `orch_answer`, `orch_message`, `orch_stop_agent`, `orch_stop`, `orch_pause`, `orch_resume`, `orch_discard` | Change; need `generation` |
| `orch_delete`, `orch_clear` | Change; need `generation`. Remove **finished** runs from the list: the coordinator keeps unfinished, waiting and recoverable ones |
| `start` | Start the coordinator; takes nothing |
| `apply` `{run_id, head}` | Ask the host to show its confirmation |

`orch_apply`, `orch_recover` and `orch_shutdown` are not offered. A test fails
when the coordinator gains an action that is neither offered nor left out.

The gateway, in order:

1. At most 16 KiB a line, strict UTF-8 JSON, exactly these five keys, no
   duplicate keys, no fractions, deep nesting refused. Anything else **closes
   the channel** for the window.
2. Listed action; `factory_orch_protocol.valid_request` on the payload. For
   `orch_start` the caller may not send `base` or `source`; the host sets `HEAD`
   and `terminal`. The workspace is the window's.
3. Rate: reads 40 then 20/s, changes 5 then 1/s, starts 2 then one per 10 s.
   Refusals are held 0.2 s. A closing window takes no change.
4. The next request is read only after the last reply was written, so replies
   cannot pile up in the host.
5. Replies are the coordinator's, validated by `factory_client.orch`, or a fixed
   code. No error text. Changes are never retried.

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

Factory agents and their commands cannot: inside their sandbox the socket's path
does not exist, and reaching it through `/proc/1/root` is refused.

### What such a process can do

- Read runs, plans, transcripts and diffs of this workspace, including runs
  started from the host.
- Start runs with any goal and model. This spends money and **keeps the
  workspace running after you close the window**, until the runs end; see below
  for runs that never end by themselves.
- **Approve plans and answer permission and network questions**, including
  giving a sandboxed agent network access for the rest of a run (decision 1).
- Message, stop, pause and discard runs, losing paid, unapplied work.
- **Remove finished runs from the list, hiding what it did there**, including a
  run it started itself. An `orch_clear` that removes nothing can have the host
  start a tidying engine only once per coordinator.
- Ask the host to show its apply confirmation within 10 s of a key you pressed,
  at most three times per window if you turn it down. It cannot confirm it.
- Disable the channel for this window, or **lie to you**: change the plugin's
  files, replace the socket (show a harmless diff and send approval for another
  plan), or draw over the screen.

What it already had without the channel: write access to your checkout (the
project is mounted read-write), your model credentials, the network, and the
files of Factory's agents and results.

What is new: driving a **host** process, and a **new parser on the host**. The
line menu this replaced let no container program approve or answer anything.

### Released coordinator behaviour the channel inherits

Neither is changed here; both are in `v2.1.428.dev0`.

- **The 12-run limit already removes history.** Starting a run when 12 are
  kept drops the oldest finished one (never a recoverable one). So repeated
  starts push older runs off the list without `orch_delete`.
- **A closing window waits for plan-awaiting and paused runs.** Unfinished,
  not-ready runs hold the owner's lease, and neither of these ends by itself. A
  program in the container can therefore keep the closing window waiting until
  you approve, stop or discard such a run.

### Mitigations

| Real | Cosmetic against container processes |
| --- | --- |
| Gateway: allowlist, no paths or commands, bounded and rate limited | Socket mode 0600 in a 0700 folder (same user) |
| Host listens on nothing; channel tied to one window and workspace | Random socket name (readable in `/proc`) |
| Agent sandbox cannot reach the socket | Any token or signature held by the plugin |
| Coordinator checks: revision, head, generation, hidden requests, run limits, time and budgets | The plugin's arming delay, read tracking and typed `yes` |
| Host-side confirmation of apply | `source` field, hidden or greyed actions |

### Host-side confirmation of apply

The channel's `apply` request names a run and its result head, nothing else.
The window (`OwnerMenu.confirm_apply`) first reads the run: for another head,
another coordinator generation, a run that cannot be applied, or a view cut to
fit a reply (objections may be missing), nothing is drawn. Otherwise the request
waits for the relay (`terminal_ui.HostRequests`), which takes it only where
something may be meant: within 10 s of a key or click, with the output safe to
draw over, and after a short cooldown; untaken for 5 s it is dropped. The relay pauses the app, discards typed-ahead
input and runs the confirmation, which shows **the coordinator's** data:

- the result summary, page by page;
- the changes to the flagged files, cut from the diff, with a plain statement
  for any the diff cannot show (`not-shown`). Where a flagged file cannot be
  picked out (past 100, flags are summed up by folder), the whole diff;
- flags acknowledged, then the reviewers' objections and their acknowledgement;
- a random `APPLY xxxxxx` code to type. Only then does the host send
  `orch_apply`, for exactly the head it showed.

Nothing written since the last reply may scroll off before the next question:
the terminal has no scrollback there. After a Factory restart it says what was
lost and offers the whole diff. A container process cannot write to the terminal or be forwarded anything
meanwhile, and cannot know the code. It can ask again and again, so: one
confirmation at a time, none for 30 s after one that was not gone through with,
and none in that window after three. The reply tells the screens why
(`declined`, `confirm-paused`, `confirm-off`, …), and name the host command
that still applies.

A container process can draw a look-alike of this screen. Typing into a fake
authorises nothing on the host, but it can still mislead you.

`tests/test_factory_confirm.py` runs it through the real relay on a real
terminal: typed-ahead, pasted, forged and repeated requests apply nothing.

## Build plan

Effort is size of new code.

| Phase | Milestone | Files | Effort | Done when |
| --- | --- | --- | --- | --- |
| 2 Channel (**done**) | A request reaches the coordinator and returns | `factory_ui_gateway.py`, `factory_ui_channel.py`, `factory_ui_relay.py`; hooks in `workspace_service.py`, `oc_box.py` | M | Hostile-input tests; live round trip; a real oc-box workspace on a host |
| 3 Read screens (**done**) | Run list, run, transcript, plan, diff, models on real data | new `factory_tui.tsx`, `factory_tui_rules.mjs`; `ui_state.py` packaging, `ui_state_tui.js` | M, ~700 | Node tests; captures on 2.6.6 and 2.6.7 |
| 4 Actions (**done**) | New goal with a model **per role**, agent count, plan-first or start at once; approve, answer, message, stop, pause, discard, delete and clear finished | as above | M, ~450 | Every screen rule has a test; a full run driven from the TUI with fake models |
| 5 Apply (**done**) | Host confirmation (decision 2) | new host module from the line menu's paging and apply code; hook in `terminal_ui.py` | S–M, ~250 | PTY tests: typed-ahead, pasted, forged and repeated requests apply nothing |
| 6 Release and removal | Docs, channel on by default, line menu removed (**done**); audit and host check before the release | `docs/cli.md`, invariants, tests | M | Security audit; rootless Podman acceptance in a VM; you decide to merge |

### Risks

| Risk | Handling |
| --- | --- |
| Gateway bug | Small, separate, hostile-input tests; review before phase 3 builds on it |
| No in-window fallback after removal if the plugin API changes | Capability checks; `oc-box tui` and the CLI still work |
| Dialog behaviour changes (preselected buttons) | Captures and assertions per OpenCode release |
| Very large diffs | Load pages as read; only flagged files must be read |
| Merge conflicts in `oc_box.py` | The hook is one helper and three lines |

## Removing the line menu

Done. Where what the line menu did lives now:

| Line menu | Now |
| --- | --- |
| `[w]` **Legacy review** (start, per-role findings) | `oc-box tui` Factory section, `oc-box factory start-review` and `findings`, browser dashboard |
| `[w]` **Legacy Python implementation** (start) | `oc-box tui`, `oc-box factory implement`, browser dashboard |
| Legacy view run, cancel, pause and resume the queue | `oc-box tui`, `oc-box factory status`, `cancel`, `pause`, `resume` |
| Recover an unfinished apply | `oc-box factory recover`, shown on the run's screen; `oc-box tui` (`R`), browser |
| Apply when the confirmation is off or cannot be shown | `oc-box factory show` then `apply`, `oc-box tui`, browser |
| List saved runs without starting the coordinator | `oc-box factory runs`, `oc-box tui`; the screens say Factory is not running and list them once `s` or `n` started it |
| Per-role models, agent count, start without plan approval | On the screens |
| Answers and approvals only from your keyboard | Gone for plans and answers (decision 1) |
| Typed codes before start, stop, discard, remove and clear | A screen to read, or a list starting on "keep" |
| Works with an older coordinator, or if routes and dialogs break | `oc-box tui` and the CLI only |

Legacy runs still need a coordinator: `oc-box factory serve`, or `s` on the
`/factory` screen while Factory is not running.

`factory_terminal_orch.py` keeps the confirmation and what the Textual view and
CLI import; `factory_terminal.OwnerMenu` keeps the coordinator's lifetime in the
window; `terminal_ui.py` keeps the terminal hand-over for the confirmation.

## Verified and not verified

All runs used disposable VMs with SELinux enforcing and rootless Podman, a fake
model provider and synthetic data.

### The first host run, explained

On 23 December, in Fedora 45 (Podman 6.1.3), the socket never appeared. The
cause was the **test setup, not the channel**: the user had no lingering, so
when the SSH session that started the container closed, systemd stopped
`user@1000.service` and with it the container (`died 143`, about 11 s after
start, before the test ran). The journal of that boot shows it and has no
SELinux denial. Replayed on purpose, the current channel gets
`podman exec` exit 255, `can only create exec sessions on running containers`,
and closes without hanging. With lingering on, the same setup works, including a
window that closes, is killed (SIGKILL, SIGHUP) or loses its container.

### A real oc-box workspace

openSUSE Tumbleweed, Podman 6.2.1, OpenCode 2.6.7, at `0e65f0f`, installed with
`install.py` and started with `OC_BOX_FACTORY_CHANNEL=1`, driven only from
inside the container:

- The window's OpenCode received the socket name. Folder 0700, socket 0600,
  both with the container's SELinux label.
- `start`, then a whole run: models, start, plan approval, two permission
  answers, diff. Delete while ready was refused; discard, then delete, worked; a
  second discard was refused; an empty clear did nothing.
- `apply` was refused (`confirm-unavailable`), as were `orch_apply`,
  `orch_recover` and `orch_shutdown`.
- Both agents ran a probe inside their sandbox: the socket path did not exist,
  and `/proc/1/root` was refused.
- With a second window keeping the container running, closing the owner window
  left no relay process and no socket; so did killing it. The second window got
  no channel. The coordinator exited.
- With the variable unset (then the default): no channel variable, folder or
  relay, and the line menu opened.
- A workspace with `--device /dev/fuse`: the channel started Factory and listed
  models.
- No SELinux denial in the workspace runs. The Fedora runs had one, `pasta`
  being refused an `ioctl` at container start, unrelated to the channel.

### Key loss from a captured `exec` (review finding, released code)

Typing 120 characters into a real window while the owner was attached to
repeatedly: **102–106 arrived without the fix, 120 with it** (three rounds each,
51 captured tab checks in each). A 2.6.7 window with a live tab report never
runs that check, so the run forced the path releases 2.6.1–2.6.6 take.

### OpenCode releases

`/factory` is offered from 2.2.6, the oldest release oc-box runs. With the line
menu removed, both `smoke_factory_*.py` scripts passed on 2.2.6, 2.3.2, 2.4.6,
2.5.1, 2.6.0, 2.6.6 and 2.6.7, inside a workspace container with fake models.

### Not verified

- A real oc-box workspace on a host after `4ef1d2f` (all six phases passed
  there).
- An enforcing host other than these two VMs, and hardware devices.
- A socket file stays in the container's `/run` if the container stops under an
  open window. It is never reused.
- The native screens: the captures show fake data.

## Reproducing

```bash
uv run --no-project --with-editable . --with cryptography python -B -m unittest \
  tests.test_factory_ui_channel tests.test_factory_terminal_launch \
  tests.test_factory_screens
uv run --no-project --with-editable . --with cryptography --with pyte --with pillow \
  python3 -B tests/smoke_factory_screens.py --captures /tmp/factory-screens
uv run --no-project --with-editable . --with cryptography --with pyte --with pillow \
  python3 -B tests/smoke_factory_actions.py --captures /tmp/factory-actions
node --test tools/prototypes/factory_native/rules.test.mjs
uv run --no-project --with pyte --with pillow python3 -B \
  tools/prototypes/factory_native/capture.py /tmp/factory-captures
```

The two `smoke_factory_*.py` scripts run inside a workspace container: real
coordinator, engine, sandboxed agents, gateway and relay, a fake model, and a
stock TUI whose OpenCode `--opencode` selects. The first reads prepared runs; the
second runs the TUI inside the host's terminal relay and drives whole runs,
including apply, with keys only. The PNG captures need DejaVu Sans Mono.
`OPENCODE_BIN` selects another OpenCode for the prototype. OpenCode always gets
a private HOME and XDG folders and `--standalone`.

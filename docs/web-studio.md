# Live 3-Pane Web Studio (`oc-box web`)

[Documentation hub](README.md) · [CLI reference](cli.md#web--studio-browser-interface) ·
[Textual TUI guide](tui.md)

`oc-box web` opens the live 3-pane browser Studio directly against your private
OpenCode 2.x workspace — verified across **Chromium / Brave** and **Firefox** —
with pinned **Open TUI tabs**, collapsible **Recent history**, live **Session
Sidebar**, fluid pure-DOM **Markdown chat** (with up to 20 MiB/file attachments
and a live thinking/tool/task wave bar), and a 6-tab **Workspace Inspector**.

Every screenshot on this page is captured from the real production `oc-box`
Studio interface running against unmodified OpenCode 2.5.1 with 100% synthetic
`orbit-web` data (no real projects, credentials, or host state).

## Quick launch modes

```sh
# Local live 3-pane Studio (auto-opens browser on 127.0.0.1):
oc-box web --project ~/devel/demo

# Local HTTPS (ephemeral .localhost CA; browser warnings if certutil/NSS is missing):
oc-box web --project ~/devel/demo --ssl

# Remote host Studio locally over SSH in one command (no local Podman/OpenCode needed):
oc-box web --ssh-host user@devbox --project /work/demo --ssl

# Manual 2-port tunnel inside an existing remote SSH session:
oc-box web --ssh --project ~/devel/demo
```

---

## 1. Status tab (default 3-pane Studio)

The default **Studio** layout pairs the left **Sessions** rail (`OPEN TUI TABS`
pinned at top with a **`+`** new-chat draft button, **`×`** close-tab controls
synced cooperatively with a live OpenCode TUI, live blinking/unread indicators
whenever OpenCode talks in active or background chats, collapsible `Recent
history`, and live `Session Sidebar`), the center **Markdown Chat** pane (always
unlocked while the model is thinking, auto-scrolling to the latest message on
tab switch or send, with a draggable vertical resizer above the composer,
toggleable inline timestamps on OpenCode responses, and full `/` slash-command
autocomplete, pickers, and server/MCP command execution), and the right
**Workspace Inspector → Status** card deck with live SVG sparklines for
workspace CPU/memory, host CPU/RAM, limits, and healthy/warning resource
pressure badges.

The Status refresh interval is a target (two seconds by default). Status,
the transcript, the prompt queue, the Session Sidebar, and the Sessions rail
can refresh independently. The Status timestamp shows the last completed
sample; a slow sample can take longer than the target interval.

The Status cards let you raise or lower the running container's CPU, memory,
and PIDs limits with the **−** and **+** controls, then **Apply**. Studio
checks the running container and its cgroup before reporting success. A PIDs
decrease must leave room above the current task count. These controls do not
change the saved workspace limits.

Scroll upward near the top of the transcript to load earlier messages, or
select **Load earlier messages**. Each request loads one bounded page for the
selected session and keeps your place while new messages continue to refresh.
Keep scrolling upward when you reach the top again to load another page.

Queued prompts appear above the composer in full Studio, including prompts
queued in the OpenCode terminal. Click a prompt to **Steer**, **Delete**, or
**Undo to draft**. Steer asks OpenCode to take that prompt at the next model
call. Undo restores a plain-text prompt to an empty composer after OpenCode
confirms cancellation. Use the OpenCode terminal to undo prompts with
attachments, mentions, or command syntax so their content is preserved.
If the native inbox exceeds Studio's read limit, Studio reports the queue as
unavailable; manage those queued prompts directly in OpenCode.

![Live oc-box web Studio Status tab showing open TUI session tabs, session sidebar, Markdown chat with attachment chip, and live SVG sparkline resource cards with synthetic orbit-web data](assets/web/status.png)

---

## 2. Sessions tab

Browse paginated root and child sessions for the workspace, filter by title/ID
or archive state, inspect session trees, favorite rows locally, open any active
conversation straight into Chat, or run guarded archive/unarchive/delete reviews.

![Live oc-box web Studio Sessions tab showing paginated synthetic orbit-web session inventory and filter controls](assets/web/sessions.png)

---

## 3. Logs tab

Inspect the private host activity journal (`activity.jsonl`), filter by source,
severity, or literal substring, copy visible entries, toggle live follow, and
verify `history.pass` sync phase metrics (`inventory_ms`, `db_hash_ms`,
`db_fastpath_hits`).

![Live oc-box web Studio Logs tab showing filtered synthetic activity journal entries including history.pass sync metrics](assets/web/logs.png)

---

## 4. Storage tab

Inspect workspace directory presence, writable container layer size, private
home volume, and filesystem metrics on demand with explicit **Refresh storage**
and **Measure usage** actions (never slowing down ordinary browsing).

![Live oc-box web Studio Storage tab showing on-demand synthetic storage inventory and measurement results](assets/web/storage.png)

---

## 5. Terminals tab

Attach directly to the workspace's persistent session shell inside a dynamic,
zero-scroll resizable terminal viewport (with detach and optional pop-out window
support). Default full Studio does not ask for a separate host-terminal
confirmation before the paired browser page controls that shell.

| To | Use |
| --- | --- |
| Paste (64 KiB at most) | `Shift+Insert`, `Ctrl+Shift+V`, `Ctrl+V` or middle click; `Command+V` on macOS |
| Select | drag, double click a word, triple click a line |
| Copy | `Ctrl+Shift+C` or `Ctrl+Insert`; `Command+C` on macOS |
| Interrupt | `Ctrl+C`, with or without a selection |

**Pasting several lines runs them.** The container's shell does not ask for
bracketed paste, so each pasted line is executed as it arrives. Check what you
copied before pasting it.

Dead keys, input methods and Alt, Control and Shift combinations reach the
shell. The browser keeps a few shortcuts, such as `Ctrl+W`, `Ctrl+T` and
`Ctrl+N`, for itself.

The terminal closes after 30 minutes without typing or pasting; output alone
does not keep it open. **Request terminal attachment** opens it again, with the
same shell and whatever it was running. It also closes at once when Studio ends
or the workspace stops. Studio itself ends after 12 hours.

![Live oc-box web Studio Terminals tab showing an attached zero-scroll persistent session shell running inside synthetic orbit-web](assets/web/terminals.png)

---

## 6. Settings tab

Configure persisted workspace-scoped browser dashboard preferences (Status
auto-refresh, refresh interval, theme, and inline OpenCode chat timestamps), host
activity logging (`journald` / private log directory), saved workspace UI
preferences (`Host drop`, `Host clipboard`, `Image preview`, `Live history sync`,
`Features sidebar`, `Activity timeline` and `Inline timestamps` add-ons, `Host
file open`, and `TUI startup logo`), and saved auto-scaling CPU/memory/PID
ceilings.

![Live oc-box web Studio Settings tab showing dashboard, host logging, workspace preferences, add-ons, and auto-scaling ceiling cards](assets/web/settings.png)

---

## 7. Chat focus layout

Switch to **Chat focus** in the top bar (or close the Inspector) to reclaim the
full viewport width for fluid Markdown tables, code blocks, long transcripts,
and attachment workflows while keeping the Sessions rail and Session Sidebar one
click away.

![Live oc-box web Studio Chat focus layout showing full-width fluid Markdown rendering alongside the Sessions rail and Session Sidebar](assets/web/chat-focus.png)

---

## 8. Factory view

> Development preview: the orchestrator is in the `2.1.338.dev0` prerelease and
> later, not in stable `2.0`. It needs Linux 6.12 or later on x86_64 or arm64.

In full Studio with a session open, **Factory** sits next to **Chat**. It
lists orchestrator runs, starts one from a goal, shows the plan, agents, open
questions, notes, changed and flagged files, checks and reviews, and applies the
changes when you say so. A failed builder or resolver keeps its run waiting:
select it to **Retry** it, or to **Drop task**, where offered. A run whose checks
failed keeps its changes until you discard it. **Delete run** removes an applied,
discarded, failed or stopped run that needs no recovery from the list, once you
confirm it: its record and any changes it keeps go for good, your checkout is not
changed and saved run reports stay. Looking at a run starts no coordinator or agent. While
Factory is stopped it lists the saved runs, and **Start Factory** starts it.
Buttons that allow, approve or apply unlock once their text has been on screen,
and wait 0.8 seconds after they appear or change. The view is absent with
`--read-only` and `--send-only`. Requirements, spending limits and sandbox
boundaries are in the [command reference](cli.md#factory).

With `--ssh` and `--ssh-host` the view follows and steers runs: you can read them,
approve a plan, answer or skip a planner's question (an answer becomes part of
the goal), allow a command once, approve a Python or npm package, deny any
request, message or stop an agent, and pause, resume or stop a run. System
packages, local services and websites can only be denied there. Starting,
applying, recovering, discarding, deleting a run, retries, fix rounds, moves,
verifications and plan changes are left to the computer that runs oc-box; for a
run's apply, recovery, discarding, further agent work and plan changes the page
shows the command. It fits a phone's screen. See
[over SSH and from a phone](cli.md#factory--over-ssh-and-from-a-phone) for what
this limits and how to reach Studio from one.

# Experimental workspace manager

> **OpenCode 2.x TUI guide.** Native session connections and persistent-shell
> integration here target 2.x workspaces. For legacy 1.x lifecycle and maintenance
> terminals, use the [legacy guide](legacy/README.md#workspaces-and-terminal).

[Documentation hub](README.md) · [Getting started](getting-started.md) ·
[Client guide](guides/clients.md)

**On this page**

| Task | Start here |
| --- | --- |
| Understand the experimental boundary | [Design and scope](#design-and-scope) · [Stable-release validation gate](#stable-release-validation-gate) |
| Install or restore dashboard dependencies | [Installation](#installation) · [Missing dependencies after a GitHub upgrade](#missing-tui-dependencies-after-a-github-upgrade) · [Card redesign availability](#card-redesign-availability) |
| Launch, navigate and use the clipboard | [Launch and navigation](#launch-and-navigation) · [Copying and pasting](#copying-and-pasting) |
| Find a dashboard section | [TUI guide](#tui-guide): [Status](#1-status), [Settings](#2-settings), [Sessions](#3-sessions), [Terminals](#4-terminals), [Logs](#5-logs), [Storage](#6-storage), [Backup/restore](#7-backuprestore), [Factory](#8-factory) |
| Review private prompts and cancellation | [Paths and passwords](#paths-and-passwords) · [Progress and cancellation](#progress-and-cancellation) |

---

`oc-box tui` is an optional Textual dashboard for inspecting oc-box workspaces,
managing native OpenCode 2.x sessions, and attaching to their persistent session
terminals. It is separate from the native OpenCode conversation TUI opened by
`oc-box start`; it does not replace that client or add a new chat interface.
The wide dashboard header shows a four-column dotted outline of the oc-box cube.
Compact mode saves the space; the native OpenCode TUI keeps its own branding.

**Status: optional workspace manager.** The first `1.8` and `1.9` releases
include the same dashboard; stable `1.6.94` did not contain it. The embedded
terminal remains experimental. The contract below describes the integrated
manager, not a completed test-execution report.
Check `oc-box tui --help` in the installed build for availability; previously
published packages need not include it. Demo/headless checks and native offline
fixtures do not establish interactive host or rootless-Podman acceptance.
See the [current source-qualified evidence](releases/1.8-1.9.md#validation-scope)
and [historical manager record](releases/tui-v1.md) for the separate scopes
of operator observations, scripted checks, and retained limitations.

## Design and scope

The compact tables, resource histories, and tabbed layout take visual inspiration
from [gputaskman](https://github.com/shanselman/gputaskman). oc-box uses Textual
with its own workspace/session integration; this is visual inspiration, not
copied gputaskman code or a claim of equivalent GPU monitoring.

The manager is deliberately bounded:

- Inspect host/workspace status without starting a workspace.
- Show saved and effective limits. Configure saved limits on a verified stopped
  workspace, or explicitly change CPU/RAM limits on the selected running workspace.
- Connect explicitly to native V2 session catalogs and keep sources distinct
  from independent host archive copies.
- Embed the existing native persistent-session terminal client rather than
  creating a replacement container shell.
- Keep log search available throughout the dashboard, not only while following
  new entries.
- Review one explicit workspace-storage removal or encrypted backup/restore
  operation, preserving normal lifecycle validators and native masked prompts.

Storage quotas, volume resizes, and Podman graphroot/runroot moves remain
outside the dashboard. Browsing never resets, syncs, starts, or unlocks a
workspace automatically. Resource updates use the host's local Podman and
the existing workspace guards.

## Installation

Starting with stable `2.0` and development `2.1`, the dashboard dependencies
are installed by default. Python-package installations include them as core
dependencies:

```sh
uv tool install oc-box
# Or:
pipx install oc-box
```

To select development in an isolated first install, explicitly allow
prereleases, for example `uv tool install --prerelease allow oc-box`. The
`'oc-box[tui]'` and `'oc-box[vault]'` extras remain accepted as aliases; stable
`1.8` package installations need `'oc-box[tui]'`. For an existing installation
without the dashboard, add it on your saved channel:

```sh
oc-box upgrade --tui
# Or add both independent extras:
oc-box upgrade --vault --tui
```

These commands work from stable or development. Verified uv/pipx owners receive
package-extra requests through their own manager, never the GitHub installer;
GitHub owners use the immutable private installer. Ambiguous plain-pip extras
or unrecognized/custom ownership receive manual guidance. Package automatic
updating remains off. Requests install dependencies only, not a credential policy,
vault initialization/unlock or dashboard launch.

The channel-aware GitHub bootstrap also includes the dashboard by default;
`--no-tui` opts out. The explicit opt-in flags remain accepted:

```sh
sh install.sh --stable --with-tui
# Or enable both optional features:
sh install.sh --stable --with-vault --with-tui
```

Review the downloaded `install.sh` before running it. The equivalent piped
bootstrap suffix is `sh -s -- --stable --with-tui`, or
`sh -s -- --stable --with-vault --with-tui`. GitHub installations keep these optional
dependencies in the private immutable release, retain opt-ins and opt-outs across
GitHub updates, and leave running releases pinned to their original copy. No
system or user-site pip installation is needed. Ordinary CLI commands load only
the standard library; the UI dependencies are not prerequisites for `start`,
`status`, or recovery commands.

### Missing TUI dependencies after a GitHub upgrade

GitHub upgrades to `2.0`/`2.1` or later install the dashboard unless you opted
out, and selecting a channel does not clear a saved opt-out. If `oc-box tui`
reports “Optional TUI dependencies are missing”, add it on the host as your
regular user with a supporting launcher:

```sh
oc-box upgrade --tui
oc-box tui
```

Add `--vault` only if you also want to request vault dependencies; an existing
opt-in is preserved without repeating it. The same selected release can gain
extras, and repeating a satisfied request is a no-op. Add `--check` to validate
support without installation or preference changes. Dependencies remain private
to the immutable GitHub release; no curl, workspace reset, history deletion or
system-Python installation is needed. Do not create a second pipx/uv copy.
An explicit TUI request against an older stable `1.6` target refuses; an inherited
TUI preference is retained for any later supporting release. See the
[channel-switch troubleshooting](update-channels.md#enable-the-dashboard-after-a-github-channel-switch).

For an explicit channel switch, use `oc-box upgrade --stable --tui` or
`oc-box upgrade --devel --tui` with a supporting target. Use `--devel` on
the bootstrap only if you deliberately want a prerelease. Older channel-aware launchers must
upgrade normally to a published release supporting the extras flags first;
branch HEAD is not automatically published. Genuinely pre-channel 1.7 launchers
retain their exceptional bootstrap route; see
[update channels](update-channels.md#bootstrap-and-older-installations).
For ordinary unrelated projects, use the installed `oc-box tui` normally. The
self-checkout launch below is specifically for managing oc-box's own source.

The initial UI dependency ranges are `textual>=8.2.8,<9` and
`pyte>=0.8.2,<0.9`. These are dashboard dependencies, not replacements
for host Podman or OpenCode.

## Card redesign availability

The card layout and follow-up input/settings polish are shared by the initial
`1.8` and `1.9` source. Their integration does not update older published
packages or establish interactive host acceptance. Channel upgrades select
published releases, not branch HEAD.

## Launch and navigation

```sh
oc-box tui
oc-box tui --project ~/devel/demo
oc-box tui --workspace WORKSPACE_ID --read-only
oc-box tui --demo
```

Syntax:

```text
oc-box tui [--project PATH | --workspace ID] [--read-only] [--demo]
```

Run normal mode on the Linux host as your regular unprivileged user, with real
TTY input/output. A selector initially focuses the chosen existing
project/workspace; the header workspace picker permits switching registrations
from every section. It changes context only, never connects or starts a service.
Without one it offers the registered workspace overview.
Opening the manager does not create an environment or become its lifecycle
owner. `--read-only` disables session mutation, backup creation/restoration,
workspace removal and terminal control/input. Explicit encrypted-backup inspection
remains available. Read-only mode is
not a promise that an explicitly requested native host connection cannot start
the native host service.

For developing **oc-box inside its own workspace**, launch an isolated,
non-editable copy from the checkout:

```sh
uv run --no-project --with '.[tui]' python -I -m oc_box tui --project ~/src/oc-box
```

An editable launcher (`--with-editable`) executes trusted host code from that
same mounted project, so attachment correctly refuses it. This is the
`trusted-path-exposure` guard, not a missing owner or terminal failure. A normal
package keeps the launcher outside the mounted checkout; `python -I` also avoids
source-path overrides. Do not disable validation, reset the workspace or replace
its marker to work around an editable launch. Editable source remains suitable
for synthetic `--demo` and isolated tests.

`--demo` supplies fixed synthetic workspace metrics and logs; native session and
terminal connections are disabled. CPU/RAM/storage readings intentionally stay
the same after refresh. They are sample values, not measurements of the host.
Run normal host mode, optionally with `--read-only`, to see live measurements.
It permits a container preview, but never contacts host services, reads the real
workspace registry or host logs, or performs host/workspace actions. Synthetic
entries are not evidence of live connectivity or isolation. Normal mode does
not gain a container-mode bypass from the existence of demo mode.

| Key | Action |
| --- | --- |
| `1`–`5` | Status, Settings, Sessions, Terminals, Logs |
| `6`, `7` | Storage, Backup/restore |
| `8` | Factory |
| `r` | Refresh the current view |
| `s` or `F2` | Open all dashboard settings outside focused text inputs or the native shell |
| `Ctrl+L` | Open Logs and focus the log search |
| `q` | Quit outside a focused embedded terminal |
| `Ctrl-]` | Detach the focused session-terminal client |
| `Ctrl+Shift+C` | Copy selected text, when the terminal forwards this shortcut |
| `Ctrl+Shift+Y` | Copy the whole visible screen as plain text |
| `Ctrl+Shift+Insert` | Paste text copied inside the dashboard into the focused input or connected shell |
| `F1` | Explain clipboard shortcuts and host-terminal paste behavior |
| `Ctrl+A` / `Ctrl+Shift+A` in a text field | Select all field text and copy the completed selection |

When terminal input is focused, ordinary keystrokes belong to the shell rather
than dashboard shortcuts, including `s`, `F2` and the shell's `Ctrl+L`. The
always-visible header log search can still be clicked without ending the shell.
Detach with `Ctrl-]` first to use settings shortcuts, `Ctrl+L` and ordinary
dashboard keyboard navigation again. Settings shortcuts also leave focused text
inputs alone, and background refresh does not take focus from the native terminal.
The compact global header stays on one line and ellipsizes long
labels rather than crowding out controls on small terminals; log search remains
available from every tab.
Nonempty editable search and form fields show an **× inside their right edge**.
Click it to clear only that field and keep typing; it does not submit the form,
connect to a source or access the clipboard. Password and disabled fields do
not offer this control.
Session and log filters update after a short **120 ms typing pause**; text and
caret editing remain immediate. Unchanged views are not rebuilt, changed table
cells update in place where possible, and favorites are loaded outside the UI
thread. These reduce display work without lowering the monitoring cadence or
turning native session discovery into an automatic action.
Closing the dashboard disconnects only its clients and releases their leases;
it does not directly stop the workspace owner or end its native persistent shell.
If the owner was already waiting to exit, releasing its final client lease lets
normal sync/stop proceed; the shell does not survive a container stop.

### Copying and pasting

Drag to select visible text throughout the dashboard: diagnostics, tables,
logs, graphs, the embedded terminal and control labels. The highlight remains
visible over colored logs, row cursors and meters. **Releasing the mouse copies
the completed selection immediately**; no extra Copy click is required. A successful
copy shows a Clipboard notification. The Logs RAW view also offers explicit
**Copy all**; ordinary controls and dialogs do not need Copy or Paste buttons. A label
drag never presses its button, changes its tab/dropdown, or activates a footer
shortcut. Normal clicks still operate those controls. Scrollbar drags still
scroll. Panel captions and settings group titles are selectable text as well.
Graph bars use `█`/`░` glyphs and histories use text sparklines, so their
plain-text copies are meaningful; clipboard text does not retain graph colors.

Completed double/triple-click text selections and explicit keyboard selection
in text fields (for example `Ctrl+A`, `Ctrl+Shift+A` or Shift+Arrow) also copy. There is no copy
while dragging, or from programmatic selection, focus, refresh or container
output. `Ctrl+Shift+C` (when forwarded by the host terminal) remains
available for an explicit repeat copy. Text fields retain their normal Textual
editing keys. In the native shell, ordinary `Ctrl+C` still interrupts and
`Ctrl+V` keeps its shell meaning; neither is replaced by a clipboard shortcut.
`Ctrl+A` selects all only in dashboard text fields; it retains its normal
start-of-line meaning in the focused native shell. A screen change or Escape
cancels an unfinished selection without copying or activating the old control.

**Copy view** (`Ctrl+Shift+Y`) copies the whole current visible screen as
plain text; it is not required for selecting control labels. The same shortcuts
work in ordinary settings and review dialogs without adding clipboard buttons.
`F1` explains them. Copying is available in read-only
mode and never confirms a dialog, changes a session, or starts a connection.
Mouse selections in tables, logs and terminals cover the displayed viewport, not
offscreen history. Scroll to the desired text before selecting, or use Logs RAW
**Copy all** for matching retained entries. Followed-log display stays
in place while its text is highlighted; bounded collection continues in memory.

For text from your desktop clipboard, focus a text field or the connected shell
and use your **host terminal's paste command**—commonly `Ctrl+Shift+V`,
`Shift+Insert`, or its context menu. This delivers a normal terminal paste event.
The dashboard does not read the desktop clipboard in the background or install
clipboard helper programs.

**Paste copied** (`Ctrl+Shift+Insert`, shortcut only) instead pastes the last text copied
**inside this dashboard**, not arbitrary current desktop clipboard contents.
It targets only the focused, enabled text field or connected native terminal;
it never connects or starts a shell. Single-line fields use normal terminal-paste
semantics; the embedded terminal keeps its existing control filtering and
bracketed-paste framing. Its 64 KiB input bound includes UTF-8 bytes and framing,
and size/full-queue rejection sends no prefix of the rejected paste. A transport
failure can occur after partial delivery; its warning tells you to inspect the
shell rather than blindly retry a possibly partially executed command.

Host clipboard delivery uses Textual's OSC 52 support and depends on the terminal
and its clipboard permissions; it is not guaranteed in every terminal, remote
session or multiplexer. Copies are bounded to 1 MiB and remain only in
the app's clipboard memory and the user-requested host clipboard. The dashboard
never journals clipboard content or adds terminal recordings. Pasting into the
native shell is still normal shell input and may enter its existing native
session/shell history. Treat copied external logs/shell
output as sensitive. OSC clipboard requests emitted by container applications
remain stripped; only completed user selections or explicit dashboard copy
actions write to the host clipboard.

<a id="seven-sections"></a>

## TUI guide

<!-- tui-screenshot:about -->
The images below are generated from the **actual Textual interface**, using
synthetic in-memory workspaces, metrics and metadata. They are read-only/demo
captures: disabled action buttons are intentional, no native service is connected,
and no archive, credential, clipboard or host-workspace operation is performed.
They illustrate appearance, **not live monitoring or host acceptance**.
[Capture details and regeneration](assets/tui/README.md).
The images are repository/source-documentation assets; installed copies without
them can use the [online illustrated guide](https://github.com/groopcd/oc-box/blob/devel/docs/tui.md#tui-guide).

<!-- /tui-screenshot -->

Shortcuts `1`–`7` keep their existing order. Wide terminals use a left navigation
rail. Below 118 columns or 32 rows the rail becomes a section picker in the header, leaving
more cells for the working view. The workspace picker and literal log search stay
available across sections; the compact header occupies two rows.

The default `oc-box-navy` theme uses restrained cyan headings, green/amber
resource accents and thin card borders. Built-in Textual themes remain selectable
in Settings. The visual inspiration is the supplied terminal dashboard and
[gputaskman](https://github.com/shanselman/gputaskman), not its GPU/model telemetry.

### 1. Status

<!-- tui-screenshot:status -->
![Status section showing synthetic host resource cards, workspace inventory, selected-workspace inspector and retained activity](assets/tui/status.png)

*Illustrative readings and storage sizes; unscanned/unknown values stay unknown.*

<!-- /tui-screenshot -->

Status presents shallow **Host CPU**, **Host RAM**, **Host Home FS** and
**Workspaces** cards, a workspace inventory and a **Selected workspace** inspector.
The table's CPU/RAM readings come from the existing report; private-home sizes
remain unknown until explicitly scanned. Running/registered counts are metadata,
not active native-session or job counts. The retained-activity card shows only
already-loaded `oc-box` journal categories, never external logs or agent calls.

The **Workspaces** card summarizes resource pressure across all running
workspaces. Use **Pressure details** for the full running-workspace snapshot
or the inventory's **Monitor** column to see individual states. **Resource
pressure** is open by default on wide layouts (and folds cleanly on compact
layouts) to show task counts (including
threads), CPU, RAM, swap, observed limits and headroom, saved settings, and
the last automatic outcome. Missing or stale telemetry stays unavailable.
These views work in read-only mode. Dashboard refresh does not drive the host
monitor or authorize a limit change.

In **Selected workspace**, use **−** and **+** beside CPU, RAM, or PIDs to stage
live limits in 0.5-core, 1 GiB, or 512-task steps. The bars use the observed
limits while an edit is staged; the PIDs bar shows `limit n/a` for an unavailable
or unlimited cap. **Apply** updates the selected running workspace after
checking the container and its cgroup. A lower PIDs limit
must stay above the current task count. The saved workspace limits stay unchanged.

**Fix**, next to **Apply**, is greyed out without a warning or critical pressure
reading. When enabled, it opens a review with the current limit, the proposed
value, and reasons a live or permanent change may be
unavailable. Choose a proposal, edit the target within its bounds, and inspect
the corresponding `podman update` or `oc-box reset` command. The command is
shown for manual use. Select **Apply** to confirm the chosen change, or close the review with
**Cancel**. Live fixes need verified spare capacity; they leave the saved
limit unchanged. To save a fixed limit in place, stop the workspace normally
and select **Fix** from its retained warning. The review does not stop or
recreate a container. The synthetic demo includes a running task-pressure
example and a stopped workspace with a retained RAM warning. Both support
local edits and command previews; Apply stays disabled in demo and read-only mode.

Host cards combine into a compact resource strip at narrow widths. The inspector
folds beneath the table when entering compact layout; its title explicitly
expands it. A manually expanded inspector remains open when resizing within
compact mode. Terminals and Logs retain their useful cells instead of acquiring
decorative resource cards. Short in-memory CPU/RAM
histories use a fixed 0–100% scale, not an auto-scaled sparkline that exaggerates
small changes. Full workspace details and mount information appear in a collapsible section
that is open by default on wide layouts and auto-collapsed when entering compact
mode; the Settings display controls can also change its visibility.

Workspace CPU's numeric percentage keeps the convention **100% = one CPU core**
and can exceed 100%. Its meter uses the observed CPU quota as capacity when that
quota is known; normalized meter/history values do not replace the numeric
reading. Unavailable or unlimited capacity is identified as such, never invented
as zero. Other unavailable readings are also shown as unavailable. System values
are what the OS reports, not a promise of exclusive resources or physical host
capacity. Presentation does not change underlying totals or the raw report data.

Cheap metrics are batched. Status and followed logs share an adjustable refresh
interval of **any whole number from 1 to 60 seconds**, default **1 second**, with an
auto-refresh control. Cadence is best-effort: a slow query does not overlap or
queue another refresh, so the selected interval is not an exact timing guarantee.
Native session inventories still require explicit Connect and manual refresh.
With no current workspace, System readings and monitoring settings remain
available; missing workspace data does not become a zero-valued workspace.

Allocated project/home/container storage scans are a separate explicit action
for the selected workspace, not part of every refresh. They can be expensive and
remain estimates:
reflinks, compression, shared image layers and filesystem accounting do not
establish exclusive physical consumption or quota headroom. Reading a mount or
filesystem capacity does not authorize changing it. See the
[resource report reference](cli.md#resource-reports).

### 2. Settings

<!-- tui-screenshot:settings -->
![Settings section showing Monitoring, Display, Workspace limits, Sessions, Logs and Safety groups in one inline page](assets/tui/settings.png)

*Earlier expanded-height capture of the session preferences, with Apply, Reset and Revert.*

<!-- /tui-screenshot -->

All dashboard preferences appear directly in the Settings tab, not a separate
window. `2`, `s` or `F2` navigates there using the normal section navigation;
shortcuts apply only outside focused text inputs and the native shell.
The categorized inline form is also usable without a current workspace:

| Topic | Controls and boundaries |
| --- | --- |
| Monitoring | Auto-refresh and a custom shared Status/followed-log interval: any whole number from 1 to 60 seconds; default 1. |
| Workspace limits | Saved and observed limits, plus a separate review and save action for CPU, RAM, tasks, and swap on a stopped workspace. |
| Display | Built-in Textual theme and expanded/collapsed diagnostics details. |
| Sessions | Scope and text filter only; changing them never connects or refreshes a native inventory automatically. |
| Logs | Follow, source, severity and literal search; these filter the dashboard, not what the logger writes. Searches stay in memory and are never persisted or journaled. External sources retain their explicit opt-in and ownership guards. |
| Host logging | Separate host-wide **Private log directory** and **Mirror to journald** controls, saved independently of session preferences. |
| Safety/terminals | Read-only information about the CLI-selected mode and terminal safety; the `--read-only` fence cannot be weakened here. |

**Reset to defaults** stages factory dashboard preferences without immediately
changing the active dashboard. Defaults are automatic
one-second refresh, `oc-box-navy`, expanded details, global session scope,
following ordinary log sources, and empty session/log filters. **Apply** makes
them active; **Escape** or **Revert** discards the reset. No reset touches containers,
resource limits, history, favorites or retained log entries, and it cannot weaken
the CLI-selected read-only mode.

**Escape** or **Revert** discards pending dashboard preference edits. **Apply** accepts only the
allowlisted dashboard preferences, for **this dashboard session only**. Changes
are neither persisted nor logged; Apply does not modify OpenCode `cli.json`, host
settings, workspace resources or credential snapshots.

To save fixed limits, stop the workspace normally, select it in the header, and
open **Workspace limits**. Fill in the limits you want to change and leave the
others blank. Enter CPU in cores, RAM and swap as sizes (for example `8g` and
`512m`), and Tasks as a whole count. Swap is separate from RAM; entering `0`
disables it. **Review limits** checks the stopped container and shows what will
be applied. Confirm to update it in place and save the limits for future
recreations. The workspace remains stopped. Demo and read-only views show the
limits without allowing changes. Workspace pressure readings warn at 75% and
become critical at 90%; kernel events and shared parent limits can also raise
the severity.

The **Host logging** card has a separate **Save Host Logging** action. Its
directory field points to a private directory, not a file; **Use default** clears
the override on save and falls back to the effective oc-box state root. Changing
that setting does not move or delete old journals, and saving creates no log
directory. Use a dedicated directory. An existing
unsafe directory or an unrecognized file with a reserved activity name is
refused rather than being adopted as a log. The journald switch is off by default.
When enabled, successfully written, validated private activity events may also
be mirrored to the local system journal. The private file remains primary, and
authorized system-journal viewers may see the mirrored metadata. Saving never
changes systemd configuration. It preserves unrelated JSON values and writes
changed settings in a private `0600` replacement file. Close other manual config
editors before saving; they need not respect the application's write lock.
Existing rotation and retention policy remains in host config, not the dashboard
form. Demo and read-only views cannot save host logging settings.

Enter refresh seconds directly in the Monitoring field. Blank, fractional or
out-of-range values show inline feedback and do not apply any other draft
preferences. Unapplied changes do not alter monitoring cadence. Drafts survive
tab changes, background refreshes and workspace selection; resource information
updates separately. There is only one monitoring form, not duplicate quick
controls. Settings and Logs Follow use narrow rounded switches with explicit
ON/OFF text centered beside each label. Click, Space and Enter retain their
native toggle behavior; focus is visible on the border.

To save different CPU or RAM limits without recreating a supported container,
exit its owner and apply them to the verified stopped workspace outside the
manager:

```sh
oc-box reset --project ~/devel/demo --cpus 8 --memory 16g
```

Use `reset --plan` to preview the action, `reset --recreate` for changes that
require an OS rebuild, and the same host CLI to opt in to automatic live
increases with a finite ceiling. Review the [reset reference](cli.md#reset).
Native config hot reload does not require
restarting the host service and does not import new vault values or host config
into a running workspace.

### 3. Sessions

<!-- tui-screenshot:sessions -->
![Sessions section showing synthetic root, child and archived metadata rows with explicit connection controls](assets/tui/sessions.png)

*Synthetic catalog only: no native connection, lease, ownership or activity check.*

<!-- /tui-screenshot -->

Session discovery is an explicit **Connect**, followed by manual refresh. Merely
visiting the tab never discovers/starts a service or synchronizes archives.
**Disconnect** sits beside **Connect / refresh** in the source toolbar, including
on compact terminals. It retains the existing cancellation/lease-release behavior.
Choose the connection before interpreting a selected session:

The table is a static snapshot between explicit operations. Background status,
log-follow and storage updates do not rebuild its rows or reset the cursor or
scroll position. Use **Connect / refresh**, or `r` while the connected Sessions
tab is active, to fetch new entries. Editing a filter, selecting a project or
performing a session action updates the relevant view on demand.

| Connection | Scope and side effects |
| --- | --- |
| Host global | The complete paginated native V2 inventory across projects, including children and archived sessions. Explicit Connect reuses an existing host OpenCode service when running, or starts an ephemeral local `serve --stdio` server with isolated `XDG_STATE_HOME` that is closed and reaped on Disconnect or dashboard exit. |
| Host project | Native project sessions plus controller-directory archive associations only where their oc-box provenance can be verified. An archive title alone is not verification. |
| Existing V2 workspace | The already-running private workspace service, through an explicit client lease. No owning start, vault unlock, or credential refresh; never redirect it to the host service. |

An incomplete/invalid inventory is not a complete list or evidence that missing
sessions were deleted. A same-looking session ID or title in another store does
not authorize a mutation there. Disconnect releases the workspace client lease;
while connected, that lease can keep an exiting workspace owner waiting before
its final sync/stop. The lease remains held until Disconnect or dashboard exit;
the dashboard makes this owner-wait effect visible. A host connection is
independent of workspace services.

Favorites are private dashboard state, keyed by source/store/session identity.
They are not native OpenCode pins and do not modify native pin APIs or
transcripts.

Native V2 **archive/unarchive** changes only the selected native session's archive
state; it is not oc-box history export or a recursive archive operation. Archived
workspace roots remain in history synchronization but are not automatic resume
targets. Archive and resume selection therefore need checking separately.

**Delete** is a guarded native recursive deletion. Deleting a parent includes
its native descendants, even when they are outside the current project filter;
the preview lists the affected native IDs and directories. Inspect the selected
source/store and full cascade, then type `DELETE` to confirm. The dashboard
refuses cascades larger than **50 sessions**, including the selected parent,
rather than presenting an incomplete review. A managed host archive with native
children is refused, not treated as an ordinary recursive-delete target.
There is no bulk-delete operation. The manager refuses mutations when
activity/ownership cannot be established or work is active or unconsumed. It
does not abort work to make deletion possible.

Native activity checks describe the connected server process, not all processes
that might access host history. A process-local connection carries a race
warning: another host client can change a session after validation and before
mutation. These guards are not a cross-process transaction or a guarantee that
recursive deletion cannot race.

Archiving never implicitly closes a running persistent shell. Deletion refuses
running terminals in its cascade, including idle shells, until they exit.
The initial inventory can be cancelled by Disconnect or exit; cancellation is
checked between pages, and its pending lease releases after the current bounded
native request. A late mutation result cannot restore a disconnected/replaced
source's rows.

The workspace source and its host archive are independent copies. Deleting or
archiving a host copy does not delete/archive the workspace source; changing a
source does not instantly update its mirror. Later normal oc-box sync may
replace a managed host copy or recreate a deleted one from a still-present
source. This manager adds no permanent mirror suppression or bidirectional
editing. Existing [sync and recovery rules](cli.md#sync) still apply.

OpenCode 1.x remains supported by the existing launcher/CLI. The new live session
manager APIs are V2-only; this guide makes no native V1 archive/unarchive claim.

### 4. Terminals

<!-- tui-screenshot:terminals -->
![Terminals section with disabled attachment controls and a disconnected native terminal widget containing explanatory sample text](assets/tui/terminals.png)

*Disconnected display fixture, not shell output; no terminal process was started.*

<!-- /tui-screenshot -->

The embedded view uses an optional `pyte` terminal emulator around a **local PTY
running the existing native persistent-session terminal client**. It is not a
new `podman exec` shell, a maintenance shell, or a mini chat interface. Terminal
creation or taking interactive control requires an explicit confirmation; a
read-only view does not authorize shell input.

Before attachment, the selected source session must be verified as a member of
the connected native store/workspace. A foreign session or independent host
archive copy is not authority to attach to a workspace shell. A live private V2
workspace owner is required for its session terminals; browsing never starts it.
If **Connect owner session…** finds no open session selected by the owner, it
opens the same picker as **Choose session…**. Pick an existing session in that
workspace and confirm attachment. If there are no live sessions to choose from,
open a conversation in OpenCode or Studio first.

The native PTY owns shell state. `Ctrl-]` detaches the local client but leaves
the native shell available for reattachment. Typing `exit` in that shell ends
it. Dashboard resize is forwarded through the existing client; TUI/web clients
may regain interactive control independently. Closing the dashboard releases
its leases, not the owner or other clients. See the
[native terminal reference](cli.md#terminal) for the existing client boundary.

The emulator is not a complete xterm implementation. Native application mouse reporting, images,
complex grapheme rendering and extended keyboard protocols are not supported;
use the native standalone terminal client for applications needing those
capabilities.

Retained operator observations cover bounded embedded rendering/input,
focus/resize and native PTY behavior with their original
`NOT_AUTOMATICALLY_PASSED` qualification. They are not a completed dashboard
acceptance block. Headless emulator output and earlier native terminal tests
cannot supply missing observations or establish lease cleanup after an
unconfirmed manager Quit.

### 5. Logs

<!-- tui-screenshot:logs -->
![Logs section filtering fixed synthetic activity entries and showing a source-scoped log-match count](assets/tui/logs.png)

*Earlier view of fixed activity examples; no external container logs were loaded.*

<!-- /tui-screenshot -->

The case-insensitive **literal** log search stays visible across all tabs.
`Ctrl+L` opens Logs and focuses it. Search applies to retained entries and can be
changed at any time, including while follow is paused. Source filtering and
follow/pause controls never disable search; it is not a regular-expression or
shell-command field. Ordinary follow uses the same best-effort refresh interval
as Status (default one second); pausing follow leaves retained entries searchable.
Log view filters and search text are session-only and never written to the
activity journal.

The table sorts by time, source, severity or message. Click a heading to sort
and click again to reverse; optional metadata columns can be hidden without
changing the source. Open a row to read its full message. **RAW** shows the
matching retained entries without table formatting, independent of the table's
sort and visible columns. Each record occupies one line; scroll horizontally
for long lines. **Copy all** copies matching retained records subject to the same
1 MiB UTF-8 limit, refusing an oversized result rather than truncating it, and
shows a clipboard notification. If matches contain output from multiple Podman
workspaces, select a scoped source before bulk copying.
RAW never bypasses validation or redaction: it does not recover discarded bytes,
arbitrary system journal fields, or pre-redaction Podman output.

The header shows **N log entries** when search is empty and **N log matches**
when filtering, with singular forms for one result. These are retained log
entries visible in the selected Logs source, not sessions, workspaces or agent
calls.
Hover for an explanation. The double-width red **❌**, with a two-cell click
target, clears only the input/filter,
restoring the unfiltered count rather than deleting logs. Search feedback stays
current while a same-source output selection is held still for copying. Changing
the source clears its old selection. A changed private journal location or a
fresh empty snapshot also clears the old private rows, rather than leaving them
available to copy under the current source.

The default oc-box activity source is the private rotating JSON-lines journal
`log/activity.jsonl` under the configured oc-box state root:
`OC_BOX_STATE_HOME`, otherwise `$XDG_STATE_HOME/oc-box`. With neither override,
the file is `~/.local/state/oc-box/log/activity.jsonl`. Default rotations are
`activity.jsonl.1` through `activity.jsonl.3`: four files capped at 256 KiB each.
Files use mode 0600 and private directories 0700; readers never create journal
files. The dashboard uses the saved host
[log-directory and rotation settings](cli.md#dashboard-state-and-activity-journal)
that bare `oc-box logs` uses. Run `oc-box logs --path` to see that private
pathname. A lifecycle command's one-off `--log-dir PATH` does not change the
dashboard source; use `oc-box logs --log-dir PATH` to inspect that private
journal. Optional system journal mirroring does not change the dashboard source.
Use **Load mirror** to read or refresh the **System journal mirror** snapshot,
independently of whether mirroring is currently enabled. It uses the same
bounded current-user reader as `oc-box logs --journald`. Ordinary follow does
not refresh this snapshot, and **All sources** does not include it. If
the reader is unavailable, the dashboard does not fall back to private files.

The dashboard's oc-box source shares validated severity and message formatting
with the read-only host command [`oc-box logs`](cli.md#logs). The dashboard
shows all retained levels, including `debug`; only the CLI defaults to `info`
or higher. Valid older entries without a severity remain readable with a
derived level. Missing or unsafe journal data is treated as empty.

Entries contain fixed event categories and allowlisted metadata. Reason codes
and metric names come from fixed lists, and metric values are bounded integers.
Entries contain **no raw arguments, environment values, errors, stdout/stderr,
prompts, conversation transcripts, pairing links, authentication or clipboard
data, or other free-form text**. The ordinary dashboard buffer retains up to
2,000 entries across its sources, with up to 1,000 private-journal entries read
per refresh. The explicit mirror snapshot holds up to 1,000 entries separately.
The journal is not a terminal recording, a native OpenCode logfile or a
permanent audit archive. Demo mode reads none of these sources.

**Podman container logs are a separate, explicit opt-in source.** Only a selected
verified oc-box-owned container may be queried: `--tail` 500 lines, a 1 MiB byte
cap and a 10-second timeout. The dashboard keeps retrieved content in memory
only; it never appends it to the oc-box activity journal. Common credential
patterns are redacted on a best-effort basis, **not proof that arbitrary secrets
have been removed**.
Container output can contain private text or unrecognized credentials. Treat
that display as sensitive; do not share screenshots or terminal recordings
without your own review. Opting in is not permission to read unrelated
containers or unlimited historical output. If the selected container is no
longer available, the dashboard reports that separately and can still refresh
the private journal.

### 6. Storage

<!-- tui-screenshot:storage -->
![Storage section showing the all-workspaces inventory and guarded single-target actions with synthetic records](assets/tui/storage.png)

*Metadata fixtures only: no storage scan, deletion or workspace removal took place.*

<!-- /tui-screenshot -->

Choose **Host OpenCode**, **Selected workspace**, or **All registered workspaces**.
These are different scopes, not aliases for a database or filesystem directory.
Host storage management is limited to individual session trees selected through
the verified Sessions connection. It never offers a whole-host database wipe.
Selected/all workspace lists read bounded registration metadata without starting
services or workspaces. All-workspaces offers individual targets, not a bulk wipe.
Sizes remain unknown until a manual scan; shared/reflink accounting is not
exclusive physical usage or quota headroom.

**Remove workspace storage** reviews one canonical workspace ID, registry and
project identity. Type the full workspace-specific confirmation. The same pinned
runtime then uses normal CLI purge checks and its exclusive lock. Existing owners
and attached clients must exit first; no forced shutdown or lock bypass is added.
Plain purge can briefly start the existing container for final history sync, and
removes nothing if it cannot copy the history or finds conversations that sync
does not cover. The dashboard does not offer
[`--discard-unsynced` or `--discard-factory-results`](cli.md#purge); use the
command line for those.

A purge refused before anything was removed shows **Workspace purge refused** and
says that the workspace was not removed; the final history sync before it may
already have updated copies on the host. The command's reason and remedy are printed in the
terminal before **Press Enter to return**; the dashboard notice does not repeat
them. If none was printed, run `oc-box purge --workspace ID` in a host terminal
to see it. A failure once removal was requested, or an interrupt, shows an
unverified outcome instead; inspect the workspace before retrying.

Project files, host conversations and verified archive recovery provenance are
retained; the UI never adds the project/history deletion flags. It does not prune
shared images, caches, global vaults or retired provenance.

**Delete selected session** reuses the Sessions cascade/activity/ownership review
for the chosen source. Host archive copies are not workspace-source deletion
targets, and a source switch cannot redirect a previously reviewed action.

### 7. Backup/restore

<!-- tui-screenshot:backups -->
![Backup and restore section showing example archive and destination paths, source scope, workspace target and disabled actions](assets/tui/backups.png)

*Earlier view with example paths, before the host migration switches. No real
archive was created, inspected or restored.*

<!-- /tui-screenshot -->

The three scopes remain explicit here. Choose one workspace from the selected/all
inventory for a full or portable encrypted `.ocbox` backup. The ordinary
[backup/restore contract](cli.md#backup) remains authoritative:
no overwrite, no in-place restore, fresh workspace/resource IDs, private rootless
ownership transport, no privilege reactivation, and stopped restored workspaces.
Whole-workspace archives can contain copied config/auth and native history, but
include global host settings and the encrypted vault only when explicitly selected.
The normal host database is not backed up. Protect the encrypted file.

The **ON/OFF switches** set what to create or restore:

- **Create:** choose workspace data, portable mode (omit the container OS), or
  host settings and vault. With workspace data OFF and host settings ON, create a
  host-only archive without selecting a workspace. To include a native V2
  credential export, enable its switch and select an existing private file by
  absolute path outside every archived directory. Supply the path, not
  credential contents. The dashboard never starts a live credential export.
  The final review shows whether the archive uses a password or public age
  recipients and lists every recipient selected in Advanced settings.
- **Restore:** choose workspace data and/or host settings. Native OpenCode
  configuration, plugins and saved credentials are a separate option that
  requires host restore. Use Inspect or Restore to detect the selected archive's
  layout before choosing host restore. A path change or a detected replacement
  clears the host and native selections. After unlocking and reviewing the authenticated
  metadata, type `restore-opencode` and explicitly approve native restoration.
  The switch alone does not grant consent. Host-only restore needs no workspace
  destination, and host files are never overwritten.

The same [host migration safeguards](cli.md#restore-host-settings-on-a-new-machine)
apply. A later OpenCode launch may execute restored plugins or use restored
permissions and credentials. If host installation is incomplete after a workspace
restore, the dashboard reports the workspace as stopped and shows bounded host
progress separately; it does not roll back or retry automatically.

For host or workspace **session-tree history**, select that verified native source
and root in Sessions, then choose the `.ocsession` kind. This is not a storage or
process checkpoint. The encrypted version-1 envelope has exactly `key.age`,
`manifest.age` and `sessions.age`; only ciphertext is staged on disk. Limits are
50 sessions, 100,000 messages and 64 MiB encoded history. Complete inventories,
quiet source ownership and checked native exports are required; process-local
checks do not eliminate races with other host processes.

Session restore decrypts and validates before an additional metadata-only review
inside the dashboard, retaining its plan and native connection in the same child.
Click **Restore reviewed data**, or focus it and press Space, to approve the
fresh IDs shown. Enter is intentionally ignored so queued password submission
cannot approve the next review. Permissions and privileged configuration are cleared; parent links
refer only to newly restored sessions. Existing history is not overwritten and
restored work is not run. Native import success alone is not accepted: history
and inventory are verified afterward. A partial failure reports observed new and
attempted IDs for explicit recovery, not an atomic rollback or automatic delete.

### 8. Factory

The Factory section shows the selected workspace's orchestrator runs: you give a
goal, agents build it in sandboxed copies, and nothing reaches your project until
you apply it. Read the [command reference](cli.md#factory) for requirements,
spending limits, sign-ins and what the sandbox does not protect. Runs started
here raise [Factory alerts](cli.md#factory--alerts) like any other.

Browsing starts no coordinator, workspace or agent. While Factory is stopped,
the section lists the saved runs by ID. Press `g` to start it and open them, or
`n` for a new goal, which also starts it; both need the workspace open. With
`--read-only` nothing can be started, answered or changed.

| Key | Action |
| --- | --- |
| `n` | New goal |
| `g` | Start a stopped Factory to open its saved runs |
| `P` | Switch the permissions of new goals between `ask` and `auto` |
| `p` | Read the plan, then approve it or ask for changes |
| `y`, `Y`, `d` | Answer a question: once, for this run, or deny |
| `r` | Answer the planner's question, or deny with a reply to the agent |
| `]` | Next question |
| `m`, `x` | Message or stop the selected builder; `x` drops a failed one's task |
| `e` | Retry the selected failed builder or resolver |
| `t` | Read the selected agent's activity |
| `v`, `o` | Read the diff or a check's output |
| `Space`, `X` | Pause or resume, or stop the run or a running round |
| `a` | Review the results and apply them |
| `f` | Start a fix round, with comments on the diff or picked findings |
| `M` | Move the result onto your newer commit |
| `V` | Verify again |
| `R` | Recover an unfinished apply |
| `D` | Discard the results |
| `Del` | Delete a finished run from the list |
| `Escape` | Back to the run list on a narrow terminal |

A new goal can give the second reviewer its own model and web access, and let
the planner ask you questions before its plan. Checks you require of every run
and saved run reports are set on the host; see
[required checks](cli.md#factory--required-checks) and
[saved run reports](cli.md#factory--saved-run-reports).

These keys act inside the Factory section, and only those that fit the selected
run are offered. A question that is not fully on screen opens in its own window.
Allowing, approving a plan and applying unlock once every line of that window has
been shown; it says which lines are still missing, and `PageDown` continues.
Answers and the approve, apply and stop buttons wait 0.8 seconds after they
appear or change. Applying asks you to confirm flagged files and reviewers'
objections when there are any.

`Del` (**Delete run**) is offered for an applied, discarded, failed or stopped
run that needs no recovery. Once you confirm, its record and any changes it keeps
go for good; your checkout is not changed and saved run reports stay.

A failed builder or resolver keeps its run waiting for you. `e` and `x` are
offered where the run can take them; see
[following and steering a run](cli.md#factory--following-and-steering-a-run).

A run whose checks failed cannot be applied but keeps its results until you
discard it (`D`). A finished result keeps its findings, check output and fix
instructions only while the coordinator runs, which a normal quit of the
workspace ends, unless saved run reports are on. Without them, read those before you quit; see
[closing, quitting and stopping](cli.md#factory--closing-quitting-and-stopping).

### Paths and passwords

The archive path is the primary field. A blank workspace restore destination
gets a visible, editable, absent sibling suggestion; displaying a suggestion
creates nothing. Inspect/restore route from bounded envelope structure, not the
filename suffix. Authentication failure never tries another engine or native
store. Enable portable mode to omit the workspace OS image. Host OpenCode scope
creates one selected native session tree when using the session format. The host configuration archive is a
separate settings-and-vault scope, not a whole-host or native database backup.

Age recipients and existing private identity-file paths are optional **Advanced**
controls, initially collapsed. Ordinary password backups require no manual key
copying: a fresh per-archive identity is generated in anonymous memory and stored
encrypted in the archive. Choose a password and keep it safely; oc-box does not
save it and cannot recover it. The provider vault is never reused as a backup
password; its existing encrypted bytes can be included with host settings.

Create, inspect and restore stay in an operation modal. Password input is a
custom masked, nonselectable editor, not Textual Input or ClipboardInput; it
submits completed input only to the existing child's private controlling TTY.
No reveal, automatic clipboard read, copied-text cache, search or clear-X action
is available there. Explicit terminal paste remains bounded and single-line.
Password confirmation starts empty and unfocused: click its box or Shift+Tab
before typing. The prompt shows **Ready** when it has input to send. Click
**Submit password** or press Enter in the password box; either submits it,
without an extra confirmation click or keystroke. The prompt then shows
**Password submitted** while the operation continues. A lost password is not an
automatic key-management problem that the dashboard silently resolves.

The manager's transient private editor is part of the secret-memory trust
boundary. Dashboard backup, inspection and restore require a verifiable
file-based Linux core-dump policy from the live kernel sysctl. The manager
and child verify a zero soft
core-file limit before accepting input; stock helpers such as `age` inherit it.
Piped or socket-based crash collectors can ignore that limit, so these or
unverifiable policies are refused before password entry. oc-box does not
change host crash settings; the trusted host policy must remain stable during
the operation. This does not guarantee Python memory erasure or protection
against a same-user debugger, swap or terminal recording. Passwords are never
stored as widget values/reactives/messages, protocol metadata, argv/env,
plaintext files, clipboard content or journal entries. Private operations refuse
Textual debugging, developer tools and
event-file logging because those facilities can record input before widget
handlers. Global copy/paste, help, palette and navigation are fenced through
child exit, including gaps between dialogs; local focus traversal remains usable.

### Progress and cancellation

The modal shows the **current stage**. For full and portable backup creation,
it periodically shows how many encrypted bytes have been written for the current
component, checked by the checksum pass, or packed into the final archive. These
are per-stage measurements, not source size, percent complete, or proof of
durable publication. Password-key protection, container stop/commit, and final
sync and publication have named stages without byte counters. Elapsed time and
the activity bar do not certify that data is moving.

The dashboard does not do an extra scan to guess a total or ETA, display raw
child output, or write a terminal transcript to Logs. It shows only the latest
measurement and discards it on a stage change or cancellation. Inspection shows
bounded metadata rather than arbitrary private manifest data.

Cancel or Ctrl+C requests the operation child's normal cleanup. The dashboard
waits for actual exit and verified completion before releasing its busy state.
There is no forced operation kill, automatic retry or rollback. Backup's existing
stop-before-password ordering is unchanged: cancellation can leave an unowned
source container stopped. Partial session imports retain attempted versus
observed fresh IDs, including cancellation after submission. Inspect the explicit
target before retrying an unverified outcome. A cancellation after completion
was already verified is identified as such, not reported as an accepted cancel.

Ordinary CLI password prompts remain unchanged. Storage removal retains its
separate foreground handoff and destructive typed review.

**Inspect backup** is explicit and available in CLI read-only mode. The dashboard
does not delete backup files: it cannot guarantee that a path still names the
reviewed archive at deletion. Verify and remove unwanted archives in the host
file manager instead. Existing screenshots may show the former delete control.
Backup file paths and decrypted transcript text never enter the activity journal.

## Stable-release validation gate

In the earlier `1.7` development acceptance, a full UI restore returned
0, but its later integrity verifier refused `manifest`; full restored integrity
remains unaccepted. The intentional extraction-root mode change 0755 to 0700
does not prove all-entry equality or the sole failure cause. Portable UI was not
armed; remaining three-scope Storage, designated ciphertext deletion,
source-removal preservation, final journal/attestation and manager Quit checks
were not completed. See the [complete limitations](releases/1.7.md#known-acceptance-limitations).

The separate six-stage CLI V1/V2 lifecycle gate **is complete** on `5573965`
with native 1.19.5/2.2.6. It is not a completed UI gate and is not to be replayed
for documentation. Prior source-qualified results are not exact-source passes
for the channel-integrated successor.

The [1.8/1.9 release guide](releases/1.8-1.9.md#validation-scope) records newer
focused operator work separately. This page describes the manager contract,
not independent proof of a release's acceptance.
Its bounded implementation/validation layers are:

1. Transport-free session domain, private favorites and fixed-category logging.
2. Optional installation, tabbed UI, cheap metrics and synthetic-only demo.
3. Explicit native host/workspace connections and guarded V2 session actions.
4. Existing-client PTY embedding, interactive behavior and lease cleanup.
5. Reviewed storage deletion and encrypted workspace/session backup/restore,
   including private in-dashboard TTY-backed prompts, progress and privacy-safe
   failure notifications.
6. Clean-candidate host acceptance and review before any stable publication.

Each integrated layer needs behavior-focused tests; declaring a phase does not
mark it passed. See the [manager test plan](testing.md#experimental-workspace-manager)
and [publication checklist](../CONTRIBUTING.md#release-gate-and-publication-checklist).
Keep the tested full commit, clean/dirty state, native executable identities and
manual observations with the evidence. Existing stable host reports validate
their own earlier source and scope. The later resource-editing controls require
separate host validation; storage quotas, resizes, and store moves remain out of scope.

The approved development publication belongs on `devel` as a GitHub prerelease
and `.dev0` PyPI version after relevant new-source CI/package/build-only checks.
Do not advance `master`, create a stable tag or publish a final PyPI version by
treating that approval as stable acceptance. Stable promotion requires complete
manager acceptance, applicable final-source gates and separate approval; this is
not an instruction to reopen stopped fixtures. A build artifact, demo or prior
native conversation-TUI pass is not the missing host evidence.

# Connect web, terminal, and dashboard clients

[Documentation](../README.md) / Guides

> **OpenCode 2.x clients.** Legacy 1.x terminal access is maintenance-only;
> see [the legacy guide](../legacy/README.md#workspaces-and-terminal).

Open another view of a running V2 workspace, or inspect workspaces using the
optional experimental dashboard without starting them.

**Prerequisites:** a configured [installation](../installation.md). Starting
with stable `2.0` and development `2.1`, **`web`, `vault`, and `tui` are
installed by default** across GitHub and PyPI installations, including the live
3-pane browser Studio (`--ssl`, `--ssh`, `--ssh-host`) and the Textual
dashboard. Earlier `1.8`/`1.9` releases required opting into `tui`, and older
`1.6` had no dashboard. An installation method is not a
[release channel](../update-channels.md).

**Contents:** [shared native clients](#open-a-shared-web-or-session-shell-client),
[web tabs and attachments](#choose-a-web-session-and-add-browser-files),
[Studio layout](#open-studio),
[dashboard setup](#enable-the-experimental-dashboard),
[dashboard tasks](#browse-and-act-in-the-dashboard), and
[validation limits](#know-the-dashboard-validation-limitations).

## Open a shared web or session-shell client

While a V2 workspace is running, open its same session from another host terminal:

```sh
oc-box web --project ~/devel/demo
oc-box terminal --project ~/devel/demo
```

The web UI and session shell terminal reuse the existing service/credentials
without ending the TUI session. Web access is host-loopback-only with a
one-use pairing link; keep its foreground command open. The owner waits for
attached clients before final sync/stop. `Ctrl-]` detaches from the session shell,
preserving it for reattachment; `exit` closes that shell. `terminal --maintenance`
retains the restricted shell.
See the [Live 3-Pane Web Studio tour](../web-studio.md) (screenshots of every
Studio tab), the [Textual TUI dashboard guide](../tui.md), and the
[V2 client guide](../opencode-2.md#concurrent-web-terminal-and-full-tui-clients).

![Unmodified OpenCode 2.5.1 TUI inside oc-box showing all 7 oc-box features Active, live History sync 13/13 (100%), and inline timestamps with synthetic orbit-web data](../assets/readme-opencode-tui.png)

Plain host `opencode --standalone` is unrelated to `oc-box create --standalone`:
it uses normal host environment/auth and does not access the oc-box vault. oc-box
continues to own a private foreground V2 service per active workspace. Original
V1 host plugins are not automatically adapted; see the opt-in [host plugin migration tools](../host-plugins.md)
and [core concepts](../concepts.md). Those source-checkout tools are not installed
oc-box commands; their optional compatibility profile and actual host sandbox
enforcement have separate documented acceptance checks.

## Choose a web session and add browser files

In full Studio (the default), the **Sessions** rail pins verified open TUI tabs
above a collapsible **Recent history**. Any canonical stable native `2.x.y`
release, including `2.3.2`, is eligible for tab mirroring. oc-box checks the
native responses or saved state rather than treating the version number as proof
of compatibility. Without `--session`, Studio picks a verified open tab, a
remembered or saved one, or a recent root session. Explicit selection wins and
must name an active root session:

```sh
oc-box web --project ~/devel/demo --session ses_example
```

The full Studio chat composer accepts images, PDFs and text files through
**Attach**, drag-and-drop or paste: up to four files per message, 20 MiB each and
25 MiB in total. No flag is needed (`--attachments` has been removed), and files
are sent only when you send the message. `--read-only` and `--send-only` have no
browser attachments. Browser/native history and provider retention still apply.
See the [web reference](../cli.md#web--studio-browser-interface) for access modes
and privacy.

## Open Studio

From a host terminal:

```sh
oc-box web --project ~/devel/demo
```

The wide **Studio** layout has the **Sessions** rail on the left, the **Chat**
view for the selected session in the middle, and the **Workspace inspector** on
the right: Status, Sessions, Logs, Storage, Terminals and Settings. **Chat
focus** gives the conversation the full width, and **Workspace manager** shows
the inspector sections at full width. The **Sessions**, **Sidebar** and
**Inspector** buttons show or hide those panes. Development `2.1` also offers a
[Factory](../cli.md#factory) view beside Chat in Studio with a session open;
[over SSH](../cli.md#factory--over-ssh-and-from-a-phone) it follows and steers
runs only. With `--read-only` or `--send-only`, the only views are **Chat** and
**Original OpenCode**, the native web view of the same session with its own
draft. See the [Studio tour](../web-studio.md) for screenshots.

## Enable the experimental dashboard

Stable is the default channel. Stable `2.0` and development `2.1` install the
dashboard dependencies by default. `1.8`/`1.9` releases include the manager as an
opt-in, and older stable `1.6` does not have it. If you opted out (`--no-tui` or
`--without-tui`) or use an earlier supporting release, add the dependencies on
your saved channel:

```sh
oc-box upgrade --tui
# Or add the independent vault extra too:
oc-box upgrade --vault --tui
oc-box tui --read-only
```

This works from stable or development without rerunning curl or creating a
second installation. GitHub dependencies stay in immutable private releases;
verified uv/pipx owners use their own manager. Ambiguous plain-pip extras refuse
with manual guidance. Requests are additive and can update the same selected
release; repeating a satisfied request is a no-op. Add `--check` to validate
without changing installation or preferences. The flags do not initialize or
unlock a vault, change credentials or launch the dashboard.

For a first installation, follow the [installation guide](../installation.md).
An older channel-aware launcher must first upgrade normally to a supporting
published release; genuinely pre-channel builds retain their exceptional
[bootstrap route](../update-channels.md#bootstrap-and-older-installations).
Channel selection alone does not clear a saved opt-out. An explicit `--tui` request
against an older unsupported target refuses; an inherited preference survives
a switch back to a supporting release.
See [extras and missing-dependency guidance](../update-channels.md#enable-the-dashboard-after-a-github-channel-switch).

```sh
oc-box tui
oc-box tui --workspace WORKSPACE_ID --read-only
oc-box tui --demo
```

Normal mode requires a regular-user host TTY. Synthetic-only `--demo` uses fixed
sample data and permits container preview without host service/registry/log
access or actions. Demo and offline checks are **not a new interactive/Podman
host acceptance pass**.

An ordinary installed launcher is appropriate for unrelated projects. To manage
the **oc-box checkout itself**, run a non-editable isolated package from that
checkout instead of `--with-editable` launcher code in the mounted project:

```sh
uv run --no-project --with '.[tui]' python -I -m oc_box tui
```

Keep trusted-path validation enabled; see the
[self-workspace launch explanation](../tui.md#launch-and-navigation).

## Browse and act in the dashboard

The sections are **Status, Settings, Sessions, Terminals, Logs, Storage, and
Backup/restore**, with shortcuts `1`–`7`; development `2.1` adds
[**Factory**](../cli.md#factory) on `8`. Navy resource cards, a workspace
table and contextual inspector use a compact section picker instead of the
navigation rail on narrow terminals. The workspace picker stays in the header.

- **Browsing is not launching.** It never starts, resets, syncs, or unlocks a
  workspace. Native V2 session connections/actions are explicit. A host Connect
  may start the native host service; workspace connections lease only an existing
  private owner.
- **Refresh without losing position.** Compact aligned meters and fixed-scale
  CPU/RAM histories distinguish unavailable readings from zero. Status/followed-log
  refresh defaults to one second, accepts whole-number intervals from 1–60
  seconds, and never overlaps queries. Sessions are an on-demand snapshot;
  background refresh does not reset table scrolling or selection. The Overview
  activity card shows only already-retained oc-box categories, not external
  output or agent/token/GPU telemetry. `Ctrl+L` opens Logs; search remains
  available while follow is paused.
- **Dashboard preferences last only for this session.** `s` or `F2` opens the Settings tab,
  not another window. Apply activates edits, Reset stages defaults, and
  Revert/Escape discards drafts. Narrow rounded switches show ON/OFF beside
  their labels. The separate Host logging save action controls the private
   directory and optional journald mirror; it is unavailable in read-only mode.
- **Save fixed workspace limits in Settings.** With the workspace stopped,
  select it, enter the CPU, RAM, task, or swap limits you want to change, and
  choose **Review limits**. Confirm to save them and apply them to the same
  stopped container. Status has separate temporary CPU/RAM controls.
- **Copy is explicit.** Visible text is drag-selectable, including logs, graphs
  and control labels; releasing the mouse immediately copies the selection
  without activating the control. Graph bars use copyable text glyphs. Logs
  RAW can explicitly copy all matching retained entries. `Ctrl+Shift+C` repeats a selection copy,
  `Ctrl+Shift+Y` copies the visible screen, and `F1` explains shortcuts.
  **Paste copied** (`Ctrl+Shift+Insert`) uses only text copied inside this
  dashboard; use the terminal's ordinary paste for the desktop clipboard.
  Clipboard actions never journal text.
- **Terminals reuse native state.** Experimental embedded terminals reuse the
  native persistent-session shell, not a new container shell.
- **Storage has three distinct scopes:** host native session trees, one workspace,
  and all registered workspaces. There is no whole-host database wipe or
  unreviewed bulk removal. Reviewed workspace removal preserves project files
  and host history.
- **Backup/restore stays encrypted and reviewed.** Scoped cards retain the action
  and secret-input boundaries. Existing full/portable workspace archives and
  encrypted native session-tree history use path-first controls, private masked
  prompts inside the dashboard, named stages, elapsed time and fresh-ID
  restoration. Optional recipient/identity controls are under Advanced; ordinary
  password backups need no key-file copying. Nothing silently overwrites existing
  files or starts restored workspaces.

Delayed session queries show animated, source-specific progress and explicit
cancellation. Failed actions use fixed actionable notifications, not raw native
errors. Lost acknowledgements leave the outcome **unverified**, not falsely
reported as unchanged. Storage quotas, resizes, and store moves remain outside
the dashboard controls.

## Know the dashboard validation limitations

See the [2.0/2.1 validation scope](../releases/2.0-2.1.md#validation-scope) and
the [1.8/1.9 scoped host and operator results](../releases/1.8-1.9.md#validation-scope).
The latter are separate from native conversation-TUI, scripted lifecycle, and
demo results.

The [historical manager record](../releases/tui-v1.md#retained-observations-and-known-limitations)
preserves the earlier `manifest` verifier refusal and uncompleted UI checks
on their original sources. Do not treat either a zero exit or feature
availability as all-entry restore integrity or lease-cleanup proof.

## Related

- [CLI client reference](../cli.md) · [V2 compatibility](../opencode-2.md)
- [Host files and image/PDF importing](host-files.md) · [Backups](backups.md)
- [Current release scope](../releases/2.0-2.1.md) · [Security](../../SECURITY.md)

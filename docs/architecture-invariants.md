# Architecture and subsystem invariants

This reference preserves the detailed per-module and per-subsystem invariants
that govern `src/oc_box/` and related tools. Read the relevant section before
changing a security-sensitive or lifecycle-critical subsystem.

Module names below refer to `src/oc_box/` unless a path prefix is given.

## Launcher, CLI, terminal UI, and resource limits

- **`oc_box.py`**: External rootless-Podman launcher and workspace lifecycle.
  Keep top-level help a short grouped command index and launcher command pages
  scoped to applicable options. Preserve dedicated command help, implicit
  `start`, and legacy selector-first parsing. Help must not resolve workspaces,
  acquire locks, consult the vault, call Podman, or touch launcher state.
- **`bootstrap.py`**: Baseline tools installed inside the container.
- **`sync_config.py`**: Container-only config refresh with dependency-cache
  reuse. V2 plugin dependencies install in place, where npm and its scripts see
  the whole config folder. Before a reinstall, rename a verified `node_modules`
  into `.oc-box-previous-sdk` and copy the small files; restore on any failure,
  drop them only once the new set is marked, and never accept an unmarked one.
  Stop a leftover npm, found by its environment marker, before restoring. Where
  the rename fails, change nothing. The registry check never cancels an install:
  read only npm's error code, and do not retry a failed install within a launch.
- **The window's input is the user's**: a captured or preparation-step
  `podman exec -i` given no input gets `/dev/null`, so setup never passes what
  the user types into the workspace.
- **`terminal_ui.py`**: Native TUI relay and startup loading indicator. Keep
  native OpenCode output/UI unchanged, except for clipboard control sequences:
  only bounded OSC 52 writes reach the host terminal. OSC 52 reads and every
  Kitty OSC 5113 (file transfer) and OSC 5522 (clipboard protocol) sequence are
  stripped. Device control strings are an allowlist: the XTGETTCAP queries and
  Sixel images native OpenCode sends. Everything else goes, including Kitty remote control and
  tmux/screen passthrough, and 8-bit DCS introducers are replaced; never add a
  DCS form whose body could carry another control sequence. Launcher stage
  progress is transient on a
  capable TTY and has no default start/done lines in pipes or `TERM=dumb`.
  Preserve actionable warnings/prompts and one final history result per attempt,
  with interruption/unconfirmed-completion cautions on recovery. Report partial
  or uncertain cleanup honestly; do not change lifecycle, eligibility, or exits.
  `--lifecycle-diagnostics` explicitly opts in to expanded launcher messages for
  one invocation; no saved default beyond quiet. The sharing host fixture uses
  it only for the owner expecting an explicit stop and checking the legacy
  pending-history line. Keep historical reports intact; offline output checks
  are not new host acceptance.
- **`status_report.py`**: Read-only host resource and storage reporting.
- **`resource_monitor.py` / `resource_observer.py` / `resource_sampler.py` /
  `resource_limit_apply.py` / `workspace_reset.py`**: Host-owned task, CPU, RAM,
  and swap pressure and optional bounded live increases; storage remains an
  explicit existing scan. Bind samples and pending outcomes to the exact local
  engine, container run, cgroup, and registered workspace. The guest monitor and
  native TUI add-on transport only advisory counters and fixed outcomes; they
  have no mutation authority. Only the ordinary owning host launch can apply
  explicit finite per-resource policies; exact readback, lifecycle gates, and
  shared parent reserves remain required. Do not retry an uncertain update or
  lower a live limit automatically. The per-user observer only reads and reports
  pressure. `workspace_reset.py` plans and distinguishes saved policy, client
  launch, verified stopped changes, and explicit OS recreation. An unsupported or
  uncertain same-container change never falls through to recreation. Test actual
  delegated cgroup and stopped-update behavior on a disposable host before
  release; synthetic and native PTY checks are separate.
- **`dependencies.py`**: Read-only feature-scoped doctor, OS package providers,
  and early preflight guidance. Keep host and workspace-container scopes
  distinct; never install packages automatically from diagnostics.
- **`version_info.py`**: Commit-derived version and author/license information.
- **`completions/oc-box`**: Standalone Bash command/option completion, emitted
  by `oc-box completion bash` and shipped in both installation channels. Keep
  Tab handling local and noninteractive; no lifecycle or credential commands.

### Build-agent permission overlay (V2)

The existing final Build-agent wildcard overrides copied ordinary global/Build
tool permission rules, including their configured denies, as before; native
smoke deliberately checks those inherited denies becoming allow. The V2 hook
changes only final asks for the resolved actual Build agent (`ask` to `allow`),
never a deny passed to it. Preserve explicit session/mandatory-policy denials,
native unknown-agent ask/deny outcomes, managed rules after the private overlay,
and all non-Build/Plan/child rules. Explicit event agent wins; omitted agent
resolves current session then native configured default, never parent. Never
overwrite session permission arrays or leak Build allowances into Plan/child
rules. Question/MCP elicitation prompts are not permission asks.

The final private `OPENCODE_CONFIG_CONTENT` overlay reenables only the generated
Build helper against lower-priority project plugin removals; managed policy
still wins. Do not assume an external agent transform runs after all config.
Keep V1 behavior, Plan/subagent rules, and plain host permissions unchanged. Do
not enable blanket native V2 client autoaccept or modify normal host `cli.json`
to fix a Build-only prompt regression. Native `--auto` and TUI
`session.permissions: autoaccept` approve asks, not explicit denials; plain-host
`--auto` still respects configured denies. Optional plain-host
`opencode --auto --standalone` is a user choice, not an oc-box command or vault
consumer. No `--auto`/client autoaccept flag is added to oc-box clients. New
native evaluator/import/reload fixtures do not establish live host acceptance.

### Workspace filesystem identity and repair

- **`workspace_identity.py`**: Generic Linux VFS directory identity,
  capability-based persistent handles, and strict fallback; shared by
  lifecycle/status checks.
- Do not treat a lost marker or changed filesystem device/inode as permission to
  create a replacement workspace. Look up registered canonical paths, direct the
  host operator to explicit `repair`, and never overwrite another workspace's
  marker.
- Device-number changes may be accepted only against a recorded matching
  filesystem ID, persistent directory handle, and inode; never infer a baseline
  from an old device number and unchanged inode alone. Upgrade legacy records
  under the workspace lock only after verification or explicit repair.
- Use common VFS APIs without filesystem-name branches. Do not promise physical
  identity on unsupported drivers or replace it with a copyable marker.
- Plain stale-workspace purge preserves project files, host history, and private
  archive-origin evidence under `retired/`; keep that recovery path tested.
- New container mounts use `:z`, and cold plugin resolution is timed before
  opening the TUI.

## Textual workspace manager (TUI)

- **`tui.py` / `tui_app.py` / `tui_backend.py` / `resource_fix.py` /
  `tui_resource_fix.py`**: Optional, host-side Textual manager. Keep ordinary
  CLI imports stdlib-only, demo strictly synthetic, browsing free of workspace
  starts/unlocks/sync, and resource changes behind explicit Status or Settings
  actions. Status CPU, RAM, and PIDs controls apply only to the selected running
  workspace and never save limits. A PIDs decrease must stay above the verified
  live task count. A separate **Fix** review (`resource_fix.py`
  / `tui_resource_fix.py`) may apply one explicitly selected pressure proposal.
  Live changes require an exact local running container and verified headroom;
  permanent changes require the verified stopped resource and reuse the CLI
  reset fixed-limit path. Retained stopped telemetry can suggest a change but
  does not prove eligibility. Edited targets still require the reviewed bounds;
  displayed commands are text only. Recheck the complete target, serialize
  updates, and distinguish verified results from uncertainty. Demo and read-only
  views may preview proposals but never apply them. Do not retry automatically or
  start, stop, or recreate workspaces for a fix. Storage limit edits remain
  deferred; do not introduce resource-control RPCs. Host session Connect reuses
  an already-running host OpenCode service when ``service*.json`` is present,
  and otherwise runs an ephemeral ``serve --stdio`` child with isolated
  ``XDG_STATE_HOME`` (pointing at the real host ``XDG_DATA_HOME``) that is
  positively reaped on disconnect/exit without creating real host
  ``service*.json``; workspace sources must use an existing private
  owner, with explicit visible client leases. To manage the oc-box checkout
  itself, run an isolated non-editable package, not `--with-editable` launcher
  code inside that mount. Preserve APP/state exposure validation; a
  self-workspace refusal is not permission to bypass it. The first integrated
  TUI release requires the current focused host runner's 42 checks (33 retained
  plus nine archived-root resume checks), ordered exits `[0,0,0,1,0,0,0,0]`. Use
  the interactive fixture's explicit `manager` mode for Textual observations;
  native `tui` observations do not cover the dashboard. Manager browsing has no
  outer lease.
- **`tui_status.py` / `tui_settings.py`**: Cell-bounded diagnostics and
  session-only categorized preferences. Keep meter columns aligned and scales
  fixed; unknown is not zero, and container CPU bars use observed quotas.
  Requested refresh defaults to one second with no overlapping queries. Settings
  must not weaken CLI read-only mode, connect sessions, or persist search values.
  Session preference Apply/Reset is separate from the Workspace limits review.
  In Settings, only this explicit review may save fixed CPU, RAM, task, and swap
  settings on the selected positively verified stopped container. Bind the
  review to the registration, stop epoch, and full persisted Podman snapshot;
  reuse the CLI fixed-limit transaction, including exact readback and pending
  intent. Never start, stop, or recreate the workspace for this action. Demo and
  read-only mode cannot save.
- **Workspace preferences and add-ons (`workspace_preferences.PREFERENCES`)**:
  The single list of `oc-box preferences` and `oc-box addon` entries. The CLI,
  Web Studio Settings and TUI Settings build their controls from it; do not add
  per-entry interface code. A new entry still needs its launch behaviour, its
  `docs/cli.md` line and its shell completion. Screens save only changed values
  through `save_controls`, so an older view cannot undo another writer, and
  `None` returns an inheriting choice to its policy. TUI demo never reads the
  preference file; demo and read-only never write it. `BOOLEAN_FIELDS` (the
  reviewed, positionally encoded web-manager save) and the Studio dashboard
  `web` values are separate and are not extended by the list.
- **`tui_sessions.py`**: Paginated metadata-only catalogs and private UI
  favorites. Preserve source/store identity, verified controller-archive
  provenance, native child cascades, and process-local activity limits.
  Archive/delete are explicit, source-specific actions, never bidirectional
  mirror synchronization. Archived V2 roots remain synchronized but are not
  automatic resume targets.
- **`tui_terminal.py`**: Bounded local PTY/emulator for the existing native
  session terminal client. Require explicit validated attachment and remote exec
  TTY; do not create a replacement container shell or record terminal output.
  Local client state is not proof of native readiness/controller ownership.
  Native and headless checks are not interactive/rootless-Podman acceptance.
- **`tui_clipboard.py`**: Explicit optional dashboard clipboard/viewport
  selection. Never read the desktop clipboard in the background, journal
  copied/pasted text, or record terminal output. User-requested auto-copy may
  write only when a real user selection gesture finishes, never during dragging
  or from programmatic selection, refresh, focus, or container output. Explicit
  UI copy and completed user selections use host clipboard support; container
  OSC clipboard requests stay stripped. Paste copied is the in-app cache, not
  the current desktop clipboard. Preserve focused shell control keys, byte/queue
  bounds, and CLI read-only fences.
- **`tui_storage.py` / `tui_operations.py` / `tui_management.py`**: Three
  distinct host/selected/all-workspace scopes, canonical bounded registry reads,
  and explicit operation reviews, typed only for destructive actions. Host
  operations target individual session trees, never a whole database. Workspace
  removal retains project/history and uses normal locks/validators; no bulk
  wipe, shared-cache pruning, or resource-limit edits. Hand secrets to existing
  masked foreground TTY prompts in the same pinned runtime, not selectable
  dashboard inputs or recorded output. Recheck review bindings in the child;
  ordinary CLI imports remain stdlib-only.
- **`tui_operation_io.py` / `tui_backup_workflow.py`**: Explicitly approved
  backup-only in-dashboard exception to foreground prompt presentation. Use a
  separate private controlling PTY and the existing child `secret_prompt`
  reader, explicit bounded readiness/review/result channels, and a nonselectable
  custom `PRIVATE_INPUT` editor/screen, never an ordinary Textual/ClipboardInput
  field. The manager's transient private editor is inside the secret-memory
  trust boundary; do not claim guaranteed erasure or an unchanged memory
  boundary. Passwords cross only the echo-disabled child PTY on completed
  submission, not protocol metadata, widget values/reactives/messages,
  argv/env/files, clipboard caches, or logs. Hold an app-wide private-input
  shield through prompt closure. Keep ordinary CLI controlling-TTY behavior
  unchanged, and all production host guards, native verification, archive
  formats, and lifecycle safety authoritative. Parent loss/cancel requests one
  interrupt and waits for real cleanup/exit; no automatic retry, blind
  process-group kill, or unacknowledged success. Session cancellation retains
  attempted versus verified/observed fresh IDs, never deletes them or imports
  more history to manufacture rollback. Require a verifiable file-based Linux
  core-dump policy from the live procfs sysctl and soft core-file limit zero
  before dashboard backup work and password prompts/submission; child helpers
  inherit the limit. Refuse pipe, socket, shadowed, unreadable, or unknown
  policies without altering host policy. The trusted kernel policy must remain
  stable; this does not protect against a same-user debugger, swap, terminal
  recording, or all memory copies. Refuse private dashboard operations when
  Textual debug, developer tools, or event-file logging are configured: framework
  input logging precedes widget handlers, so selection exclusion alone is not a
  sufficient privacy boundary.
- **`tui_notifications.py`**: Allowlisted actionable toasts plus persistent
  notices. Never show raw errors or journal them. Distinguish preflight refusal,
  unverified mutation acknowledgement, and completed mutation followed by failed
  refresh.
- **Dashboard purge refusals:** the child reports a refusal only when the error
  carries `nothing_removed`. Plain purge sets it for any error that leaves before
  `args._purge_removing`; guarded purge while no removal stage was recorded. A
  new removal step must come after that flag. Every other failure, and every
  interrupt, stays unverified.
  Only for a marked `BoxError`, the child also prints the CLI's `oc-box:` line on
  the suspended foreground terminal (bounded, without control text), unless
  `history_outcome_reported` says it is there already. The notice, result channel
  and logs never carry that text.

## Activity journal and logging

- **`activity_log.py` / `logs_cli.py` / `tui_logs.py` / `log_config.py`**:
  Private bounded fixed-category activity journal plus explicit in-memory
  dashboard external log views. `oc-box logs` is host-only and read-only, with a
  stdlib-only private default. It must not write journal, workspace, or history
  state or read native OpenCode or container logs.
- CLI and dashboard share validated severity and message formatting; only the
  CLI defaults to `info` and higher while the dashboard includes `debug`. Valid
  legacy rows remain readable. Missing or unsafe journal data fails closed to
  empty; JSON Lines with no matches emits nothing. Preserve legitimate owned
  legacy state permissions while keeping log directories/files private. Reason
  codes and metric names use closed sets; metric values are bounded integers.
  `factory.failed` rows carry only a closed-set step and cause, live in their own
  ring so that older launchers never meet them, and are read with the activity.
  They must not crowd it out: the coordinator writes only so many an hour, and a
  read gives them at most a quarter while there is other activity (`newest`). A
  follower reads `sliding` windows, which drop only their oldest rows.
  Never journal raw argv, errors, env, stdout/stderr, prompts, transcripts,
  pairing links, authentication, clipboard data, or other free-form text.
- `logs --tail` reads an independent private preparation ring beneath the
  selected log directory. Keep ordinary activity files readable and writable by
  older launchers; never mix the newer preparation schema into them or the
  system journal. Owning start/reset/web and sync preparation may append fixed
  task starts and outcomes before returning; do not move existing
  history/shutdown writes into lifecycle deadlines. Quiet setup discards
  selected installer streams; bare launcher `--verbose` or `--verbose=ALL`
  restores them on the console only.
- `--capture-preparation` opts in to a third, private detail ring on
  start/reset/sync/web. Keep it fixed-category and non-mirrored. Classify only
  explicitly selected quiet npm streams; native preflight can report fixed
  substeps without opening its private transport. Unknown formats, excess
  output, and unavailable logging must be reported without affecting
  native-version eligibility, timeouts, process exits, or lifecycle cleanup.
  `logs --tail --details` reads both preparation sources without changing
  ordinary readers or launchers. Never widen capture to native clients,
  config/auth/history protocols, or interactive prompts; reading logs does not
  change a running launch.
- Dashboard external-log redaction remains best-effort, not a guarantee of
  arbitrary-secret removal. RAW dashboard output uses only validated/retained
  display data and follows source/query filters without table formatting.
  Explicit bulk copy stays clipboard-bounded and never exposes pre-redaction
  input. System-journal browsing is explicit, never merged into the default
  source view.
- `log_config.py` loads bounded host `logs` policy without writes or following
  config symlinks. Only a separate, explicit Host logging save may persist the
  private directory and mirror choice, preserving all other configuration. Demo
  and read-only views cannot save; there is no log migration or setup during
  config edits. Existing custom destinations are checked without creation;
  custom writes verify reserved names and the records of every file affected by
  rotation or retention before changing the ring. Never adopt unrelated files or
  guess at corrupt custom records. Keep default-journal crash recovery
  unchanged. Logger flags are invocation-local, never environment switches or
  config edits; invalid saved policy fails closed even with explicit overrides.
  Only default/start, reset, stop, sync, terminal, and web accept launcher
  `--log-dir PATH`, `--journald` / `--no-journald`, and
  `--lifecycle-diagnostics`. `--log-dir PATH` overrides valid `logs.directory`
  and also works for private `logs` reads, including `logs --path`; only an
  append can create the directory. Journal location is independent of workspace
  registration. Rotation and age/space retention apply only on appends, only to
  the owner's validated managed files, and never modify the system journal or
  move old logs.
- `logs.journald` is a host boolean, default false. Launcher flags override it
  for one invocation. Mirror only successfully appended, validated activity
  events to existing local systemd-journald with native priorities. The private
  file remains primary; sink errors cannot affect lifecycle results. Do not
  start/configure daemons or add ordinary systemd dependencies. System journal
  visibility and retention follow host policy. `oc-box logs --journald` is
  read-only, independent of the writer setting, and incompatible with
  `--log-dir`. It expressly selects the current user's mirror via local
  `journalctl`, with the same severity and workspace filters, limit, follow, and
  JSON Lines support. On unavailability give fixed safe guidance to use the
  private default, never fall back automatically or expose raw errors. Mock
  backends are not host journal acceptance.

## OpenCode runtime, service, history sync, and recovery

- **Group write on history storage** counts only when someone else could use it
  (`history_reader._writable_by_others`). Accept it only for the account's own
  primary group, with no other member or account in it, names listed by local
  sources alone, and no access list. Anything unsure refuses; write for
  everyone always refuses. Checks on the private runtime, system configuration
  and purge markers stay strict.
- **A closed window does not stop the container** (maintainer decision): the 2.x
  `oc-box` command that owns a session, and `oc-box web`, leave `SIGHUP` at its
  default. Closing their window ends the host process and the container keeps
  running; the OpenCode server it started exits when its control pipe closes.
  Terminal access is often for maintenance or testing and must not decide whether
  the container runs. Do not treat the running container as a leak, and do not
  add a hang-up handler that stops it. Leaving the owning command normally still
  stops it.
- **`opencode_compat.py` / `opencode_v2_io.py`**: Version-specific 1.x/2.x CLI,
  native transcripts, private V2 service leases, and credential refresh.
  Preserve V1 database/history; never save forwarded vault env in service config
  or connect workspace activity to the host shared service. V2 history discovery
  includes paginated child sessions; only a complete valid inventory may retire
  missing source IDs, retaining their archives. Sync copies main conversations
  only (no `parentID`); keep agents in the listing, since a running agent marks
  its main conversation busy. Coverage is the project folder plus, from
  anywhere, the conversations of each git project (never the shared `global`
  one) whose canonical folder is this one or that has sessions here. An
  unexpected project reply is an error, never folder-only coverage.
  Three places decide it and must agree: `sync_inventory`, the live worker's
  `_session_inventory`, and `_db_session_hashes`; bump the disk-state digest
  version when the checksum scope changes. `session_inventory` stays folder-only:
  it has other callers, and released Studio pins its exact source. Guarded purge keeps its strict
  every-session, project-folder-only rule. Keep host archives independently
  replaceable, with namespaced relationships as metadata, not native parent
  links or revived permissions. Reject unsettled/omitted history and verify
  native imports; CLI conflict success is not proof of synchronization.
  Never delete or replace a host conversation without a verified `synced`
  checkpoint unless `_check_host_copy` shows nothing would be lost: an oc-box
  title, and every host message ID in the new copy. Message IDs are
  workspace-namespaced, so that shows oc-box wrote them. A check that cannot run
  keeps that conversation only. A refused create (409, or CLI "Session already
  exists") changed nothing and records no ownership. The result
  reporter prints fixed text and drops the error, so held conversations are
  recorded on the sync report (before any re-raise) and named there by ID. A 1.x import never refuses:
  onto an existing conversation it keeps the old title and text, adds new
  messages and reports success. So 1.x looks the host copy up before the first
  unrecorded write (a missing one is named in `Session not found: ID`) and
  deletes and re-imports a permitted one. 1.x reports any failed export that
  way too, so it never deletes on that answer: it imports, reads the copy back
  and records it only if the same check passes (the import may then have added
  messages to a copy that is held back). Recorded writes are not read back, so
  records made by releases without this lookup count as records.
  A record does not permit discarding what was written on the host: archive
  message IDs carry the workspace namespace, so a copy holding any other ID
  (switch and end-of-run markers aside) is kept, named and its record dropped. Every delete
  before a re-import looks first: the direct writer in its own server, both
  command-line paths, and background sync, which leaves a kept copy to exit sync.
  Messages removed in the workspace keep their namespace and are still removed.
  Native delete takes child conversations with it, on 1.x (found with `db`) and
  2.x alike, so no copy with children is deleted. Purge looks at each recorded
  copy just before deleting it: one written on the host or with children is kept
  and named, and one that cannot be checked stops purge, keeping the workspace. Background sync leaves
  unverified copies to the exit sync.
  Container exports are untrusted: before any archive or host import, require
  unique message/part IDs and parts that belong to their message and session,
  and refuse a 2.x-shaped export from a 1.x workspace. A 1.x host imports
  `part.messageID` as given, so it could otherwise add text to an existing host
  message. Archive remapping accepts only native `ses_`/`msg_`/`prt_` forms,
  which keeps distinct source IDs distinct in the host database.
- **Container output is bounded:** every session export or listing read from a
  container is captured with the history worker's payload limits
  (`run(..., output_limit=...)`) and refused past them with a fixed message.
  Never capture it through an unbounded file or `memfd`.
- **An oversized session costs only itself:** a refused export is marked
  `history_session_oversized` (direct capture) or answered with the non-fatal
  `OVERSIZED` reply (history workers, which keep serving; the host reads past an
  over-limit body without buffering it). The pass keeps that session's last
  archive, writes no checkpoint or snapshot stamp for it, synchronizes the rest,
  and still fails with no retry eligibility. Audited and guarded purge passes,
  and any unverified cleanup, stop at once. Background sync defers it to quit
  instead of exporting unchanged content again.
- **No in-container background service (V2):** only `serve --service` resumes
  claimed sessions, and it cannot see that another server on the same database
  is still running them. The copied config sets `disabled: true` in
  `service.json`, merged into a standalone workspace's own settings. Never copy
  host `service*.json`, start that service from oc-box code, or register a
  private oc-box server as it (a native `service stop`/`restart` would then kill
  the window). Explicit native `service start`/`restart` is not prevented.
- **`workspace_service.py`**: Foreground V2 owner, same-user runtime-socket
  client leases, and host-loopback HTTP/WebSocket relay. Control credentials
  remain ephemeral memory only; no published container/LAN ports or shared host
  service. Owners wait for attached clients before sync/stop, and lifecycle
  locks remain exclusive against reset/purge/backup. Attach never refreshes
  credentials.
- **Quit with running work (V2):** `offer_to_wait` asks before the exit stop.
  It only delays the ordinary interrupt, job cancellation, settle and sync; it
  never replaces them, and no failure in it may skip history sync. Without a
  terminal it proceeds to the stop.
- **Factory coordination (`factory_client.py`, `factory_service.py`):** An explicit
  per-workspace coordinator serves one versioned protocol on a private,
  same-user Unix socket. Browsing never prepares a workspace or starts the
  coordinator. Browsing or an idle Factory coordinator does not hold a native
  workspace lease. `snapshot` is the only request besides the orchestrator
  actions. It is answered only while the launching window is there, which
  `status` relies on, and its capability list is how a client recognises a
  coordinator from before the orchestrator. Such a coordinator's reply lists its
  own runs, so keep the larger reply limit for it. An unknown action or error
  code from another release gets a fixed message.
- **`/factory` in a window:** Every owning V2 TUI launch offers it unless
  `--no-factory` or the saved `factory` preference turns it off; `--factory`
  asks for it and fails loudly. A default launch skips it where it cannot work
  and never fails on its account. No coordinator starts at launch: opening the
  screens starts nothing, and only `n` or `s` on them starts one scoped to that
  owner. `/factory` always answers: it opens the screens, or says with a fixed
  message why it cannot and what to use instead (channel off, this OpenCode
  cannot show or offer it, an older release's coordinator, no answer). Ask only a
  coordinator this launch started to exit (`orch_shutdown`), and do so before
  waiting for workspace clients, since its workers hold owner leases. It refuses
  while a run is unfinished; never force it.
- **The host's apply confirmation (`factory_terminal_orch.py`,
  `terminal_ui.py`):** The only host screen; no terminal output can ask for it.
  - The relay takes a channel request only within ten seconds of a key press or
    click, when it is safe to draw over, and drops one untaken after five
    seconds. Never count what a terminal sends by itself, some of it on request
    of the guest (query replies, reports, focus, motion), and keep `ENQ` out of
    the output, whose answerback looks typed. A slow relay is not an idle
    terminal: end an unfinished sequence only after the input was seen idle.
  - The terminal has no scrollback there, so nothing unread may leave the screen
    before a question: every row written since the last reply is counted, and
    Enter is waited for before one would scroll away. Test what is on screen at
    each prompt on an emulated terminal, not what was written.
  - `suspend` turns input reporting off and resets whatever would move or cut
    text (margins, origin and insert mode, scroll region, character set) or make
    Enter send something else; `resume` restores the app's modes and forces a
    repaint. Escape sequences in an answer still reject it; do not relax that to
    hide a mode that was left on.
  - The idle limit counts from the last input. A screen the user did not end says
    why and holds the terminal until an Enter on an empty line after a pause,
    discarding what is typed meanwhile: never return to the app under someone who
    is typing.
- **Factory host channel (`factory_ui_gateway.py`, `factory_ui_channel.py`,
  `factory_ui_relay.py`):** For the Factory screens inside OpenCode; only for the
  owning window that offers `/factory`, unless `OC_BOX_FACTORY_CHANNEL` is set to
  anything but `1`: an unrecognised value must turn it off. See
  [the design](plans/factory-native-ui.md).
  - Any process in the container can use it. By decision, that includes starting
    runs, also with a second reviewer model or web access for reviewer 2
    (`START_FIELDS`; never `system_installs`), retrying a failed agent, starting a fix round, approving plans, asking
    for changes to them and answering permission, package and service requests
    and the planner's questions. Apply
    is the exception: only the host's own screen may send `orch_apply`. Never
    forward it, or accept `ack_flags`/`ack_findings`, from the channel.
  - The relay is not a security boundary. The gateway treats every byte as
    hostile: one bounded request at a time, the next only after the last reply
    is written; anything but the exact envelope closes the channel for good.
  - Offer only actions listed in the gateway, never paths or commands.
    `orch_recover` and `orch_shutdown` stay out. `orch_delete` and
    `orch_clear` are offered by decision; the coordinator alone keeps
    unfinished, waiting and recoverable runs. Of a new run the channel sets only
    `START_FIELDS`; the host sets `base` and `source`. Replies carry data or a
    fixed code, never error text.
  - `system_installs` is the host CLI's alone: the gateway refuses it, and so
    does the coordinator for any other `source`. A new start field is refused
    from the channel until it is added to `START_FIELDS` on purpose. Rounds have
    no supervisor (`_dismiss` ran), so the option approves nothing in them.
  - The host listens on nothing and gives the relay no credential. A channel
    that cannot start never stops a launch.
  - Requests run in the opening window's context: `factory_menu_ready` reads
    context variables, which a new thread does not inherit. Test ownership with
    the real `Owner`, not a stand-in.
- **History of removed workflows:** Development builds kept it in
  `factory/runs-v2.json` and `factory/runs.json`. Never read, rewrite, delete or
  reuse those names: the user keeps the files until purge, and a rollback finds
  them unchanged. A new incompatible record shape of any Factory state needs a new
  file name, not an edit in place.
- **Factory agent sandbox (`factory_sandbox.py`, `factory_agent.py`,
  `factory_result.py`):** An agent runs stock OpenCode in private user, mount,
  network, IPC, UTS and PID namespaces, with Landlock ABI 6 (Linux 6.12) or
  later and a seccomp filter, on x86_64 or arm64 with 64-bit pointers. Every step
  must succeed or nothing runs; never add a weaker fallback, and never let `auto` permissions or start-right-away widen it. The
  project, the workspace home (except toolchain folders and, read only, the
  folders of the OpenCode setup that `factory_setup` names), added volumes and
  private system files are hidden, and only the agent's folder is writable.
  - Only Landlock ABI 9 (Linux 7.1) judges `connect()` to a socket file. Below
    it the command and the launch's first process create no Unix socket: no
    `socket(AF_UNIX)` and only stream and seqpacket `socketpair`. Standard
    streams there must be pipes, files or `/dev/null`, as a socket handed in
    would get around the filter. Never give a socket back by another route (a
    descriptor handed in, a newer system call) without something that keeps it
    inside. The forwarder alone keeps the full filter. A run on such a kernel
    says so to the user and to its agents.
  - No kernel gets `io_uring`: its three system calls are unavailable, and an
    anonymous file, which a ring is, is refused as a standard stream. A ring's
    operations pass the filter and can run as whoever made it.
  - Another architecture needs its own system call numbers, checked against the
    kernel's headers and run on a real or emulated kernel.
  - Never grant a tree that holds `/etc`, `/opt` or `/usr/local`. A mask is
    dropped when its file is replaced from outside, so only files public at
    launch get a rule, each checked on the descriptor the rule is made from.
  - Walks of system folders skip what changes under them and never refuse for it:
    builds and tests create and delete files there, and rules decide what can be
    read. Masks over private files are only a second layer.
  - The hidden checkout is an empty, listable folder, so links into it find
    nothing. The sandbox user and group are named in copies of `/etc/passwd` and
    `/etc/group` mounted over them inside the sandbox, from public content only.
  - The forwarder runs under a higher process limit than the command, and
    OpenCode's commands under a lower one than its server, so neither can be
    starved of threads. Losing a thread or a connection must not stop a listener.
    The lower limit comes from a launcher-written read-only file that bash reads
    (`BASH_ENV`), and the config pins bash; MCP, language and formatter servers
    and plugins do not go through it.
  - The server's `PATH` holds system and toolchain folders only: it runs `git`
    and `rg` with its environment, so nothing the box can write may stand in for
    them. The virtual environment, `VIRTUAL_ENV`, `UV_PROJECT_ENVIRONMENT` and
    the uv cache reach only the shell tool's commands, through that file, told by
    `OPENCODE_SESSION_ID`. The server has `UV_NO_PROJECT=1`: `uv run` in a listed
    server would otherwise install the project anew there, running packages'
    build code at server start.
  - Installing runs packages' code with the whole box writable. After `prepare`
    the checkout is made anew from the pinned commit and the box emptied, keeping
    only the virtual environment and the uv cache, so a server starts from
    committed content. npm, run with `ignore_scripts`, installs after that with
    system tools, so nothing other installations left shapes `node_modules`,
    which the server and listed servers do load. Never start a server in a copy
    left as installed (`serve=False`, for checks). What the server starts must
    not load anything from the kept environment or cache; a command does.
  - Agents never ask for session titles (a title is set at creation and the title
    agent disabled): a dropped title request is charged its whole reservation.
  - Never discard the cause of a failed launch or server: `factory_sandbox.note`
    keeps a step and an errno, signal or exception name, which the engine sends
    to the host journal. Fixed user-facing codes and messages do not change.
    The coordinator adds one for an engine that dies or stops answering, unless a
    workspace stop was asked for.
  - The private copy holds only what is reachable from the pinned commit. Do not
    use a local clone: it copies staged and stashed content.
  - The only ways out are coordinator sockets (model relay, note and request tools, the
    relay to keyed MCP servers, and either approved hosts or an open agent's
    proxy and resolver). Never share the
    container's network. Inside, the forwarder serves them on loopback, port 53
    included, and an open launch mounts its own `resolv.conf` in its own mount
    namespace; if any of it cannot be set up, nothing runs.
  - Never run host Git or any unsandboxed process in an agent's folder, and
    never read a file there by path. Results leave as a bundle from the
    sandbox's standard output, checked in a second throwaway sandbox.
  - End a launch by ending its PID namespace's first process, never by listing
    and killing processes; it also ends when the coordinator or launcher dies.
    Confirm that no thread is left before collecting or removing its folder, and
    keep the folder if that cannot be confirmed. `/proc` keeps outer process IDs
    (a new one cannot be mounted): `pgrep` lists them, while `pkill`, `psutil`
    on the launch's own processes and sometimes `ps` fail inside.
  - Agent commits are bounded before the work. `collect` sizes the uncommitted
    files before `add` and the new objects before `bundle`. The review script and
    the stage prelude share `factory_result.BOUNDS_SCRIPT`: `measure` before Git
    unpacks a bundle, and `listed` or `differences` to bound a listing, folders
    included, as it is read and before anything merges or reads a tree. A new
    step that imports or walks commits goes through these. A bundle is not read over
    `_BUNDLE_LIMIT`, nor a checkout file over twice `MAX_CONTENT`.
  - Every launch with `_STEP_ENV` gets `factory_sandbox.MEMORY_LIMIT`; Git run
    outside a sandbox goes through `bounded_run` or `limit_memory`. Both name a
    refusal. It is the backstop, not the limit: trees of agent commits are walked
    by `differences` in the scripts, never listed by `diff-tree`, `log --raw` or
    a captured `status`, because Git queues a listing before it prints. The walk
    also bounds each changed path (`WALK_DEPTH`, `WALK_PATH`): what lists a
    path's folders, in the engine too, costs the square of its depth.
  - A protocol line holds 1 MiB and escapes all but ASCII, so a count or a
    length in characters does not bound it: what an engine reply or event takes
    from paths, messages or output goes through `fitting` or `fitting_end`
    (`factory_text`). A list of paths for a sandbox script is a frame on its
    standard input, never an argument, which Linux caps at 128 KiB.
  - A result can hold `MAX_CONTENT` of new content and as much old. The derive
    script writes it to a file entry by entry and the stages read it that way:
    nothing outside the script holds more than one entry, plus the new content
    for apply. Keep it so. A limit a result is over is named by a key of
    `protocol.RESULT_LIMITS`, whose sentences state the numbers. Any apply
    written elsewhere must take `MAX_ENTRIES`, `MAX_CONTENT`, `MODES`, the path
    limits (`_PATH_BYTES`, `_NAME_BYTES`, `_DEPTH_LIMIT`), `_JOURNAL_LIMIT` and
    the `digest` format from `factory_engine_stages`.
  - `stop` may come from another thread: every launch takes the same lock, and a
    command it kills makes its operation raise instead of returning a result.
  - An agent whose copy holds other agents' work (any `source`: reviewers, the
    resolver and a fix round's fixer) never loads project configuration: the
    engine decides that, not the coordinator, and `load_bundle` refuses the
    collided or fixer's checkout otherwise. A
    path filter is not enough, as trusted configuration can name any file.
    OpenCode still adds a nested `AGENTS.md` near files it reads: a reviewer's
    checkout stays at the base, and in the resolver's and fixer's those the
    builders changed are as at base in the working tree (skip-worktree keeps
    theirs in the index).
    A collided one is settled in `AGENTS.md.factory-collided` and moved back
    before the resolution is checked.
  - The resolver and fixer keep the user's setup and its dependencies
    (`keep_setup`), with no local MCP server, formatter, language server or relative skill folder, as
    each would start in or read from that copy, and with the committed
    `AGENTS.md`. Check what OpenCode loads with project configuration off when
    the image moves to a new one.
  - `project_config=False` alone is for reviewers. Their server starts with empty
    home, configuration, data, cache and virtual environment folders.
  - Change permissions in agent folders only through descriptors that pin a
    real directory. Never close a pipe another thread reads, and cut the relay
    before stopping an agent.
  - Server replies, exports, paths and command output are untrusted. OpenCode
    prompts are not a boundary.
- **Factory screenshot checks (`factory_screenshot.py`,
  `factory_engine_stages.py`, `factory_orch_stages.py`, `factory_cli.py`):** A
  check whose program is `oc-box-screenshot` is an ordinary plan check, shown
  whole wherever checks are approved. The engine runs the driver inside the
  offline check sandbox, on this check's own loopback pages only.
  - Never run the workspace's browser outside the sandbox, not even for its
    version. The engine looks for it by name; whether it starts is asked in an
    offline sandbox, in a copy made for that (`stage-browser`), with the
    environment a check has, and any failure offers no screenshot check.
  - A crashing browser is reported on the user's computer: a piped
    `core_pattern` runs despite the sandbox's core limit of 0. Run none that is
    known to crash, not even for its version. Full Chromium without Unix sockets
    (`usable`) ends with SIGABRT; without a writable config folder it ends with
    SIGTRAP, so every run gets home, config and cache folders of its own.
  - The rule covers tests: they decide what to skip by finding and reading a
    browser (`browser_here`), never by running one, as collection happens outside
    the sandbox.
  - A picture without words is no evidence. Before the server command runs, the
    driver draws two words on a blank page of its own and requires different
    pictures, else the probe and the check fail (`NO_TEXT`). Detect this by what
    is drawn, never by package or font file names.
  - A page passes only with the HTTP answer and the load event of its own main
    document (the navigation's loader and frame), with a status from 200 to 399.
    Anything missing fails. Everything read from what the served code can write
    is bounded.
  - Chromium runs with `--no-sandbox`. Never weaken the agent sandbox to keep
    Chromium's own: no user namespaces, writable `/proc` or Unix sockets for it.
    Use it only for these offline checks; give no agent with network access a
    way to browse with it through oc-box.
  - The page, the server and the driver share one sandbox, so the whole report is
    untrusted: a pass is evidence, never a security gate or a reason to skip a
    review or an acknowledgement.
  - Pictures leave only on the sandbox's standard output, never by path. The
    driver makes each canonical (`file_preview_png`) inside the sandbox and
    prints it on its own line, then one short report line. Outside, parse only
    that line, bounded, decode the pictures and only check their shape
    (`validate_canonical`): never normalize one there, as a few KiB can cost
    seconds of CPU. They are bounded per picture and per run and stay in memory,
    apart from a reviewer's own copy; never put
    them in result bundles, state files, the journal or logs, and never print
    image escape sequences. The host chooses file names and writes them private
    without replacing, only on the user's command, with a warning that agent code
    drew them. It opens the folder through no symbolic link and creates them
    relative to that descriptor. The one exception is a link on the way down to
    the home folder that is root's, below folders that are all, up to `/`,
    root's and writable by no one else: neither agents nor the project can make
    or swap one. Check and read it through the descriptors of those folders,
    never by path again. Never follow a link below the home folder.
    Nothing opens the pictures on its own.
  - Only the host's command reads a picture. Neither Studio view, local or over
    SSH, nor the screens inside OpenCode offer that read. After a restart there
    is none, whatever a saved run report brings back.

- **Factory model relay and keys (`factory_relay.py`, `factory_engine.py`):**
  The relay holds the model key outside every sandbox; an agent holds only its
  own relay token. It forwards only allowlisted, re-serialized requests (no
  provider-side tools or remote URLs) to an HTTPS endpoint, or HTTP on the
  workspace or host, and refuses other OAuth sign-ins.
  - Keys never reach the host coordinator, an agent's config, environment or
    files, argv or logs. `factory_engine.read_provider_secret` is the only code
    that reads a model secret, and only the chosen provider's. Catalog entries lose
    configured keys, headers and request bodies on arrival, and listing decides
    support without reading any secret.
  - GitHub Copilot uses the workspace sign-in only through `CopilotRoute`: an
    exact Copilot API host and its one inference path (the host also serves
    GitHub's MCP server and agent APIs), and headers rebuilt from scratch.
    Without a stored active sign-in it takes `COPILOT_GITHUB_TOKEN` only, never
    `GH_TOKEN` or `GITHUB_TOKEN`.
  - The committed project config chooses no destination and no secret: a model
    must have the same package, URL, model ID and configured key in the catalog
    of a folder without project config, which also names its variables. Both
    catalogs are waited for: a cold server loads one only when asked.
    GitHub's three token variables are read for `github-copilot` alone, after
    its host is checked. A Copilot model pointing elsewhere than GitHub's hosts
    is usable only where the user's own setup points it there (an enterprise),
    and the refusal names the project's config when it does not.
  - A folder's model list is a snapshot that fills as its plugins run, so an
    unchanged list proves nothing. Read it only once `/api/plugin` lists plugins,
    which OpenCode does after they have all run. A list that never loads, or
    that lacks the chosen model when its key is read, is refused as not loaded,
    never blamed on the project's config.
  - A variant of a key-based model may only select options; never copy its
    headers or connection settings into the sandbox.
  - Every request is charged to the agent's budget and its run's shared budget
    before it is sent, reserving at least the model's output limit, and runs in
    parallel only while the budget covers each request at its worst; one that must
    wait is held in the relay, keeping no request or parsing slot, and dropped if
    its client leaves or the relay closes.
  - Answer refusals so that only sign-in problems read as one: OpenCode treats
    every 401 and 403 as such and retries only rate limits (429 waiting or busy,
    402 budget used up, 400 refused request). Unknown cost
    counts as the reservation. Never leave a relay without a budget, and report
    a spent budget from the relay's own codes, not from OpenCode's error type.
  - The user's saved `factory_local_limits` multiplies the ceilings only while
    every route an engine has loaded is local by address (`is_local`; never a
    Copilot route). An unreadable preference means 1, and `off` is a ceiling no
    run reaches, never a missing budget.
  - Restricted network access (`EgressProxy`: dependency preparation, and
    asking per website) is HTTPS `CONNECT` on port 443 to approved host names,
    with the TLS server name checked. Preparation's registry route is closed
    before the agent first starts.
  - Open network access (`OpenProxy`) is for the planner, builders and the
    resolver only, never preparation or checks. The one exception among
    reviewers is the second one of a run started with `reviewer_web`, which gets
    `webfetch` and open access, or the website gate, where OpenCode has a
    `webfetch` tool (otherwise no network), and none of the run's local
    services (`local` false); it never gets project configuration, setup, MCP,
    a shell or `websearch`, and the user's refusals of pages stay. Otherwise:
    `CONNECT` to any
    port, and plain HTTP with one request per connection.
    - Look a name up once per connection, dial only a judged address and judge
      `getpeername()` again. Never dial a name.
    - Public means `public_address`: outside the special ranges it lists (never
      Python's `is_global`, which differs by release), IPv6 in global unicast,
      a NAT64 address judged by its inner one, not assigned to this machine, and
      neither on an on-link prefix nor a gateway in this namespace's routes. A
      default route, also one split into short prefixes, is not on-link.
      Unreadable routes refuse. Anything else opens only for an exact enabled
      host and port (`Services`).
    - The container sees only the host interface that pasta mirrors. So an
      engine also refuses whatever the host reports (`host_networks`,
      `HostNetworks`): its addresses, attached networks and gateways, a family
      it cannot read as a whole. `EngineLink` sends the report with `init` and
      every 5 seconds; without one under 30 seconds old nothing is public, and
      it is no sign of life. Never log or save it. This covers open access, the
      website gate and dependency preparation.
    - A refused name and one that does not exist answer alike, so private names
      cannot be told apart.
    - Keep only outcomes, never hosts, URLs or headers; bound connections, head
      sizes and silence.
  - `DnsResolver` reads only the question and asks the system resolver for A and
    AAAA of the fully qualified name. Never pass an agent's bytes to a name
    server. A name with no public address does not exist inside. Names are still
    a way to send data out, which open agents have anyway.
- **Factory agents' MCP servers and their keys (`factory_setup.py`,
  `factory_relay.McpRelay`, `factory_engine.py`):** The workspace server's
  `/api/config` answers with keys filled in, so only the engine sees it. Only
  builders and the resolver get MCP servers, the resolver only remote ones.
  - The planner, also as the run's supervisor, is opened with `mcp` false, so its
    setup has no server, relay, script or key, a user-level policy denies every
    MCP server, and its session rules deny all but reading, skills and the web
    (`_PLANNER_TOOLS`), whatever the subagent rules say.
  - The committed project config can define local servers too. Only listed names
    are given to agents. Each unlisted one that the planner's server reports, which the plan
    shows as left out, is also denied to builders by name in a user-level policy:
    it outranks the project's policies and needs no plugin. The engine refuses a
    builder before it has read them. A name with `*` or `?` denies more, never
    less.
  - Every agent that reads the project's config or has a setup (`guarded`) also
    gets the guard plugin (`factory_agent`), loaded last, which removes each
    server that is neither remote nor listed. The resolver's lists none of the
    user's: one would start in the builders' work. Keep it a package folder:
    OpenCode skips a plugin it cannot load without an error. A user-level policy
    lets it load against a project's, and a server that does not list it as
    active is refused, after it started.
  - This is the whole guarantee; do not describe it as fail-closed. The guard and
    `mcp.use` policies act in the order plugins register, so they cover what is
    there at setup, a configuration change and OpenCode's API, but not a server a
    plugin adds after its own setup, which runs listed or not. Plugins and agent
    commands start programs themselves, the guard and its policy are files the
    agent can write, and with a guard that does not load, a plugin's server can
    run before the refusal (a planner denies by policy what is there at setup).
    Process admission cannot tell an MCP server from any other command of the
    box, so the sandbox is the boundary. When the image
    moves to a new OpenCode, check the order of the guard, the policy precedence
    and both sides of that guarantee with `tests/smoke_factory_agent_mcp.py`.
  - The user's `policies` must beat the project's, as in the workspace. Config
    content ranks below a project's, so they also go first into each agent's
    user-level config, from the documents the workspace reports for the project:
    all but the project's own and the launcher's profile, in OpenCode's order
    (of two documents the earlier counts). Factory's own rules follow and win.
  - A plan lists the servers (`setup`) by name, program and variable names only,
    never a value, argument or address. The workspace's come from the very setup
    builders are later given, made once; the project's from what the planner's
    own server reports for the base commit, never from a read of its files.
    Servers that a plugin adds are in neither, as only a running agent has them;
    the documentation says so.
  - A remote server the committed project config defines is not relayed: the
    agent's OpenCode connects to it over the agent's network, with what the
    committed files say. Factory adds no key of the user's to it.
  - Every remote server of the workspace's configuration is reached only through
    a relay of the agent's own: a key can sit anywhere in its address. Address and headers stay in engine
    memory: never in `Setup.config` or `files`, a `repr`, the box, argv, logs or
    a reply to the coordinator. The box holds the relay's loopback address and
    token.
  - The upstream is HTTPS, or HTTP on the workspace or host; a private address is
    allowed. The agent chooses only the server's number: path, query and
    configured headers are the user's, its request headers are an allowlist of
    what stock OpenCode's MCP client sends, and redirects are never followed. The
    one rewrite is OpenCode's own `codemode=false`, with its fallback on 400 or
    404 (it never applies either to the relay's loopback address). The fallback
    sends again only a GET, the handshake and the listings (`_MCP_REPEATABLE`),
    never a tool call: a server can have made its change before it answered with
    an error. The server reads the bytes itself, so whatever another reader could
    take differently is not sent again (a name twice in any case, another member
    or encoding, a differing `Mcp-Method`).
  - No reply byte passes as received. Errors are rebuilt from the code, protocol
    versions and two session texts OpenCode reads. JSON and each server-sent
    event are parsed, have every key replaced and are written anew; what cannot
    be parsed or is content-encoded is withheld. Reply headers are allowlisted.
    A server that returns a key transformed can still disclose it, and the relay
    is no permission boundary.
  - A key is every query value, header value (and what a Basic one encodes),
    user name, password and path part that does not read as words, from 8
    characters, also spelt with JSON or URL escapes. Prefer removing an ordinary
    value over passing a key.
  - Bound what a reply makes the engine build: the model relay's value count,
    and a few places for large bodies, replies and stream events per relay. A
    hang-up is `POLLRDHUP`, never an empty read: unread bytes hide that.
  - A stored sign-in or an `identity` leaves a server out. Find sign-ins from the
    connection types of `/api/integration`, never `/api/credential`, after the
    cold folder lists its servers.
  - A local server reaches agents only when its name is in the `keyed` list the
    coordinator sends from the user's private `tool-keys.json`. Its environment
    and command line are readable in the box.
  - Copy nothing else that can hold a key: of web search only the provider,
    formatter and LSP settings only when boolean, of `experimental` only listed
    switches, no agent `request`, and no instruction, skill or plugin address
    with a user name or query. Of plugin options only booleans, numbers and the
    listed URL and name strings are taken; a key can have any name.
  - Every file copied into the box (`AGENTS.md`, instructions, server scripts) is
    read with its links followed, and never when that lands on a credential file,
    a `PRIVATE_HOME` folder or OpenCode's data (`followed`).
  - A setting never widens what an agent reads: a `skills` entry binds only a
    folder of skills outside the home's dotfile trees (or a known skill folder),
    and outside the known ones only each skill's own folder,
    `readable_dirs` never grants `PRIVATE_HOME`, and a relative path stays below
    the configuration folder. Configuration above the checkout in the box is
    removed before launch, as an installation can leave it there.
  - Agents never get what the launcher writes into a workspace for its own
    session: its plugins (the Build one allows every question of `build`, which
    agents run as), neither linked nor left enabled by ID, its `build`
    permissions, its guide skill and its launch note. Whatever else it comes to
    generate needs the same, tested with the launcher's own output.
  - Check what OpenCode sends again when the image moves to a new OpenCode:
    a header the relay drops makes a server fail, not leak.
- **Factory orchestrator (`factory_orch.py`, `factory_orch_protocol.py`,
  `factory_orch_stages.py`, `factory_engine*.py`, `factory_note.py`):** The host
  coordinator makes every decision; the engine in the workspace container only
  runs agents and reports. Everything it reports is untrusted: validate it, clip
  it and render it as plain text. The workspace's own unsandboxed session can
  tamper with the engine; do not present it as protected from that.
  - Allow nothing the user could not read in full: `once` and `run` need the
    action and every resource displayed unclipped, `run` also every pattern,
    and the question must be among those shown. Quote each line of an agent's
    note so it cannot pose as another message.
  - Long commands are shown whole (`COMMAND_BYTES`, `COMMAND_PARTS`): the
    engine sends them uncut with its own copy of these limits, and both sides
    keep what they list within one message (`QUESTION_BYTES`, `_questions`).
    One-line previews may cut them; nothing that only previews may answer. A
    surface must page or scroll the whole text: an inner scroll box would let
    a read gate pass unread rows.
  - Showing them must not widen `ask`. A grant never allows unasked a list over
    16 resources or a resource over 1000 characters (`_GRANT_PARTS`,
    `_GRANT_CHARS`) or anything a question would offer only to deny (`_shown`),
    and only a request whose resources all fit
    `REQUEST_ITEMS` and `RESOURCE_BYTES` offers `run`.
  - Match grant wildcards without backtracking.
  - Show what the user approves or compares (commands, patterns, paths, hosts,
    diffs, output, model names) through `factory_text.visible`, which writes out
    invisible, default-ignorable and right-to-left characters; prose keeps
    right-to-left letters. Escape, never drop. Text that never went through it
    takes one `raw=True` pass, which also writes out the escape mark; shown text
    is passed again only without it, in the coordinator over whatever an engine
    reports and in the screens. A request with control or format characters can
    only be denied, and a plan must fit its limits as shown.
  - A review names what it judged by `_change_set(head)`, which does not look
    like a commit. A plan or review that cannot be read is asked for once more in
    the same session; parsing stays strict, and unreadable never means approval.
    The retry never takes an objection back: after an unreadable first reply an
    approval counts only if that reply plainly approved and held no objection or
    findings (`_settle_review`).
  - Never resend after an unconfirmed prompt, reply or apply; only the user's
    answer to that question repeats a reply. A turn is over only when every sent
    prompt was seen, no input waits, nothing is pending, no session of the
    agent's server is active (a subagent has its own) and no command runs in the
    background, unless it has for `BACKGROUND_SECONDS`.
  - A run's time counts while its turn goes on and no question holds it.
  - Builders and the resolver follow the rules of the `general` subagent. Where
    session rules deny tools instead (without those rules, and for reviewers),
    name each Code Mode tool family: those tools run even with `execute` denied.
    Reviewers run with project configuration disabled.
  - With `ask`, an edit of what OpenCode or git loads (`_CONFIGURATION`, which
    includes every absolute path in the agent's box) is confirmed like a
    command: it can start programs that hold the agent's keys. OpenCode names an
    edit relative to the session's folder, absolute outside the checkout, and
    does not follow links, so `ask` also denies creating or moving sessions.
    A broader grant never allows such a path. Committed symbolic links add to
    these paths (`linked_configuration`): what linked configuration points at, and
    links that lead to configuration. Such agents get no formatter or
    language server, which load executable project configuration unasked. Check
    this against stock OpenCode when the image moves to a new one.
  - A note's sender is the socket it arrived on. Reviewers and the planner get
    no notes, and reviewers no network but the second one's `reviewer_web`,
    whose review says so. The planner, builders and the resolver
    get open network access; with `ask_websites`, builders and the resolver
    instead get a gate that asks about each website, enforced outside the agent,
    and the planner none.
  - Checks run offline, and model-written code is checked out only after the
    registry route is closed. A failed check, or a missing or invalid review,
    blocks apply, with no acknowledgement that lifts it.
  - The planner may not remove checks. A replaced command can still run less, so
    a result's check keeps it (`replaced`, empty once a restart lost it),
    every surface shows it, reviewers get both commands, and apply needs
    `ack_replaced`. Which runs had one is saved in `replaced-v1.json`;
    `orch-v1.json` saves a passed one as `checks_passed` false, so that an
    earlier release, or a lost list, never applies it unasked.
  - A failed check never discards finished work (`keeps_work`): the run is
    `failed`, names the checks, and keeps its results until the user discards,
    deletes or clears it. Making room never drops it, and it holds no lease and
    counts against no unfinished-run limit. Its summary ends with
    `KEPT_SUFFIX`, which surfaces use to offer and word removal honestly.
  - The user's required checks (`required-checks.json`) are changed only by the
    host CLI, which nothing in the workspace can run: the container mounts no
    oc-box state. A run reads them at start and an unreadable or invalid file
    refuses it, never counting as none. The coordinator puts them first in every
    plan and so in every check copy, so that no other check can rewrite what one
    runs; the planner, its retry and a revision see only their own.
    `--protect` globs go to `stage-describe` (every path where the file cannot be
    read on reload) and flag `required-check`, listed first. Apply rereads the
    file and refuses (`checks-changed`, or `orch-checks` when unreadable) unless
    every check required now is one the result on this head passed
    (`required-verified.json`); removing one blocks nothing. They fix which
    command runs, not what project code does when it runs.
    A coordinator that does not report `required-checks` would ignore the file:
    `checks --add` refuses while one runs.
  - Known, accepted limit: check verdicts, of required checks too, are what the
    workspace's engine reports, so a hostile workspace could report a pass, and
    the apply gate compares definitions with reported passes. Never describe it
    as protection against the workspace. Having the host run required checks
    itself is wanted later and is not built.
  - The planner's checks are tried on the unchanged code, in the same kind of
    copy as the base side of verification, before the plan is offered or any
    agent starts. The planner hears each failure, its output clipped and given
    as data, and may revise the checks once, never again; a reply that cannot be
    read keeps them. A revision may give a failed check a new command under its
    name and add checks while there is room, but never drops or rewrites another
    (`_revised_checks`). The plan view carries the command that was replaced
    (`replaced`) and what was left out (`restored`): every surface shows them,
    commands through `visible`. A plan view's `baseline` is optional, as older
    coordinators send none; a known one is not run again after the build.
  - A failed builder or resolver is held (`_hold`): its attempt is stopped, the
    others go on and nothing combines until the user decides. Only
    `orch_retry_agent` starts another attempt and only `orch_stop_agent` drops a
    builder's task; nothing is retried or dropped by itself. The resolver is held
    also when `stage-resolved` refuses its work, and cannot be dropped.
  - Offer a retry only once the engine confirms (`discard` answers `stopped`)
    that no process of the attempt survives and its folder is gone, never while
    its `open` still runs. An unanswered or unconfirmed discard leaves drop and
    stop. None either when the run's budget is used up, after `ATTEMPTS`, or for
    a finished or uncertain run. A reason outside `RETRYABLE`, a lost link, a
    requested stop or a changed container ends the run (`_over`).
  - `attempt` in a retry is the one to start, so a repeated request starts no
    other. Engine events carry it and stale ones are dropped. A later attempt is
    opened with the same `source`, so the engine leaves project configuration off
    for a resolver.
  - `offers` alone says what can be done; surfaces repeat no eligibility rules.
    It and the other newer view keys are sent only for `extras: true`, which the
    client drops when an older coordinator calls the request invalid. Attempts
    and failures are never saved. Dropped tasks are the builders that ended
    stopped, and reviewers, the result and the apply screen name them.
  - Usage shown per agent and run (`_meter`) is what the engine reports: accept
    only whole numbers, never let them go down, and use them for nothing but
    showing; the relay alone enforces the limits. It is kept in memory, and
    where there is none show nothing rather than zero.
  - A round (`_start_round`) puts the result aside (`_STASHED`) and builds a
    candidate in a new `tool` engine that never removes the run folder. Every
    way out that is not adoption goes through `_end` or `_keep_previous` and puts
    the result back; meanwhile the saved facts and the replaced-check marks
    describe the previous result (`_before`), so a restart finds it. Adopt only
    a complete candidate that fails no check which passed before
    (`round_verdict`).
  - A candidate is written to `round/`, renamed to `results/<head>/`
    (`stage-keep`) before the new head is saved, and mirrored to the top-level
    files older releases read (`stage-adopt`) only after. Reads take `head` and
    use its slot, so the saved head stays readable after a crash at any point.
    Round agents have folders of their own (`-r<n>`), since earlier folders can
    hold results, and share the round's allowance, not the run's budget.
  - A fix round is never started by itself: the user starts it, or a program in
    the workspace through the `/factory` channel (`orch_fix`, which names the result's
    `head` and the round, so a repeated request starts no other), for any result
    still in memory and not applied, `ROUNDS` times. Without a failed check or
    requested changes it needs a message (`needs_message`), comments or picked
    findings. A comment must name a file and line of the result's own diff and a
    finding one of its reviews; with either, the fixer gets only the picked
    findings, and the quoted diff lines as data. The fixer's result
    must descend from the previous head; only its tree is committed on the base
    (`stage-fixed`). Checks and both reviewers run again.
  - A waiting plan is revised only at the user's comment (`orch_revise`), which
    leaves `awaiting_plan` at once so that the old revision cannot be approved.
    Nothing there fails the run, except losing the engine; what cannot be done
    keeps the plan. A revision may drop the planner's own checks, each listed in
    `dropped`, never a required one, and keeps a replaced check's `replaced`.
    From the command line a revised plan is approved only with `--revision`,
    since the workspace can revise one the user read.
  - Every result and apply screen lists the plan comments and answers the agents
    took as the user's (`result.said`), since the workspace can send them too.
  - Reviewers of a fix round, and of every later round, are given the messages of
    the adopted fix rounds as the user's instruction. Since any program in the
    workspace can send one, every result and apply screen lists them
    (`result.asked`).
  - A result without a single check says so (`NOT_TESTED_TEXT`) in its summary,
    its results and every apply confirmation.
  - An objection is never taken back: while any result of the run had one, the
    saved verdicts keep it and apply needs `ack_findings` (`_object`), whatever
    later reviewers say. `orch_apply` must name the rounds that were read
    (`result_round`), and every apply screen shows the round's changed files and
    earlier objections.
  - Moves and verifications are rounds too: a run has at most `RUN_ROUNDS` (6)
    rounds of every kind, of which `ROUNDS` (2) fix rounds. `_start_round`, the
    only place a round starts, enforces the total; the round's line says when a
    limit is reached (`used_up_text`). `round` counts every round, `fixes` the
    fix rounds.
  - `orch_start` looks its request key up again under the lock that creates the
    run, since the owner check releases it (`_started`).
  - A move (`stage-move`) merges the result onto the checkout's `HEAD` with the
    result's base as merge base, so rewritten history works while that commit
    exists, and a resolver settles conflicts in a copy at `HEAD`. The new base
    takes preparation and linked configuration from its own files and drops the
    checks' baselines (`_rebase`); both are stashed. Adopt a complete moved
    result even if checks fail, since it is the one that matches `HEAD`, and
    require a new confirmation.
  - A verification keeps every check result and reviewer verdict there is
    (`_carry`) and asks only for what is missing: neither a check nor a reviewer
    can be re-rolled.
  - `orch_apply` releases the lock for the owner check, so it checks the run,
    head, rounds, write set, blockers and acknowledgements again under the lock
    that enters `applying` (`_appliable`).
  - A `_Stages` context belongs to one pass or round (`run.epoch`): once the run
    moved on it is cancelled and writes nothing, since a stopped round's thread
    can still be in it. `stage-keep` never removes a readable slot, which may be
    the only copy of the saved head. A run reads finished before its first
    pass's thread is over, so that thread never closes an engine once a round has
    started: the round retires it as it takes over.
  - No round is offered while engine work that runs a check or writes the
    stored results is not known to be over (`run.unconfirmed`), since it goes on
    after the coordinator stops waiting: its reply, or an `end` that answers
    `stopped`, confirms it, and for a check also a `stage-checks-close` that
    does. A write whose call fails with `uncertain` false (never sent, refused,
    or raised) is over too. The engine answers `end` only once its result writers
    (`_RESULT_WRITERS`, in step with `_RESULT_OPERATIONS`) are over, and from
    reading `end`, or from shutting down, it admits no writer and no `remove`
    (`_CLOSED_AT_END`); admission and `ended` share `Engine.lock`. A check copy
    is registered before it is prepared, and kept until its cleanup succeeds.
  - A failing run that holds described, not fully verified work keeps it
    (`_keep_unverified`), marked before the engine link closes, since a run-mode
    engine removes the results of a run it was not told to keep. It is saved so
    that every release refuses to apply it.
- **Factory requests for packages and services (`factory_needs.py`,
  `factory_orch.py`, `factory_engine.py`, `factory_note.py`):** Only builders and
  the resolver get `factory_request`. The coordinator decides; the engine only
  reports and carries out. Nothing is approved without the supervisor's parsed
  verdict or the user's answer, whatever `ask` or `auto` say, and a supervisor
  that cannot decide leaves it to the user.
  - Check every name with `factory_needs.parse` at the tool, in the coordinator
    and again before an install: registry or repository names and exact versions
    only, never an address, path, file, option or range, and never through a
    shell. apt-get reads an unknown name as a pattern and `name-` as a removal.
  - The supervisor is the planner's own read-only session, kept open until the
    reviewers start. It holds no slot, spends the run's budget, takes one request
    at a time and never ends the run. A turn waits for its answers. Reviewers
    take no part; they are only told what was added.
  - System packages go to the user unless the run was started with
    `system_installs`, services unless they are on the user's list
    (`services.json`, read at planning). The engine installs as root in the
    workspace container: it never stops or repeats a package manager, stays until
    one ends, and an unconfirmed install is never tried again.
  - Approved Python and npm packages are added to the preparation of later agents
    and check copies, so they arrive over the registry route before model-written
    code is checked out: wheels only, no npm scripts, and outside the checkout
    (`{venv}`, `{box}`).
- **Factory goals, plans and notes stay in memory:** Persist only run facts
  (`factory/orch-v1.json`, which takes no new key: add a file instead, as
  `rounds-v1.json` for the round count, kind and outcome): never
  goals, titles, plans, task text, notes, questions, requests, package names or
  reasons, commands, grants, transcripts, findings, output or keys, there or in
  logs, argv or project files. The one exception is a saved run report
  (`factory_reports.py`): only the host CLI turns reports on, per workspace. A
  report holds goal, plan, the user's comments, check output and review results
  in `factory/reports/`, and nothing else above. Never write these anywhere
  else, never read a report back to decide anything, never send a report itself
  over the channel or log one; a failed write never marks run storage broken.
  Free text in a report is saved as written and not scrubbed: never claim a
  report holds no secret or key. An agent's own database holds its prompts only in
  its sandbox folder, which goes when the agent finishes. The combined bundle and
  diff stay in the workspace home until apply or discard; after a restart `ready`
  and kept results are derived from them again, and what was only in memory is
  gone. A kept run is saved as `ready` with `checks_passed` false, which no
  release saved before, so an earlier release keeps it with apply blocked rather
  than removing it.
  2.1.338.dev0 ran the engine without HOME and stored them below the passwd home.
  When the workspace home has no state for a run, the engine copies the bundle
  and state from there: plain files of its own user, through no link, the state
  last. Only their absence fails the run; anything else keeps it `ready` to be
  tried again. The old folder is kept, for a rollback, until the user removes the
  run (discard, delete or clear-finished); then it is removed, through no link.
  - While reports are on, a reload may read one back to show its own result
    (`_reopened`): same run, base and head, only where its checks, replaced marks
    and review decisions agree with the saved verdicts, and only after the view
    validators. It fills what is read, marked `from_report`; `apply` needs and
    blockers stay as derived from the saved facts and the engine's describe, the
    run stays `restored` (no round), and a report that is off, damaged, of another
    result or in disagreement leaves `details_lost`. Never let a saved file grant
    or unblock anything, or withdraw an acknowledgement.
  - What a result says of its rounds in words is saved with it (`_history`) and
    shown again, so a round a workspace program started stays visible. Keep it
    in `run.history`, never in `fix_messages` or the other fields a round reads;
    a new line on a result belongs in both `_round_result` and this history.
  - The round count is a saved fact, never read from a report: a reload restores
    `run.rounds`, so `view.round` and `apply --round N` stay as before and an
    apply naming another number is refused. No round is offered after it.
- **Factory coordinator ownership and lifecycle (`factory_orch_daemon.py`,
  `factory_orch_host.py`, `factory_service.py`):** One coordinator per workspace,
  detached (`factory serve --detached`: own session, no terminal, no secret in
  argv) so that runs survive the window. Only an explicit user action starts it,
  through `factory_orch_daemon.ensure`, and only with a ready workspace owner.
  - Find the detached coordinator with `orch_snapshot`; `snapshot` fails once
    the launching window is gone. Orchestrator actions check the container and
    the request generation, `snapshot` the launching owner.
  - Never start or stop a container. A run is bound to the container ID, start
    time, PID and stop request captured when it began; any change fails every
    unfinished run that is not `ready`. A requested workspace stop is the reason
    (`container`), whatever failed first, but not for checks that had already
    concluded, whose work is kept.
  - Hold the owner's lease only while a run works or waits for the user, not for
    a `ready` one. Factory labels its holds, so a waiting owner does not ask to
    close them.
  - Refuse `shutdown` while any run is unfinished, `ready` included, or keeps
    work. With its launching owner, exit after 30 idle minutes with no such run.
  - Without that owner, a detached coordinator serves while any such run is
    left, a ready or kept one only while its container is watched (saved and
    recovered ones included), then `GRACE_SECONDS` more for clients to read the
    outcome. What it refuses meanwhile names why (`owner-gone`,
    `already-serving`), and `status` reports what it holds, only reading. A
    normal quit stops the container, so it ends the coordinator too.
  - `status` never filters out an unfinished apply (`recoverable`): it keeps no
    coordinator alive, so with none running `status` reads the saved state for
    it, and every listing gives its `recover` command.
  - A coordinator outlives an upgrade and keeps running its release, holding
    that release's use lock. Views are validated by exact keys: a change of
    shape must consider a newer client meeting an older coordinator. The apply
    confirmation can wait longer than such a coordinator lasts: it starts one to
    go on reading, and sends nothing if the generation is no longer the one its
    results came from: a coordinator that could not save may be followed by one
    that loads older state.
  - Nothing resumes after a restart: `applying` becomes `uncertain`, other active
    runs `failed/interrupted`. A reopened result is marked `details_lost`, or
    `from_report` where its saved report gave the details back; say so rather
    than show it as complete. Saved results not read yet are
    `results-loading`, never missing. Listing saved runs without a coordinator reads private state
    and starts nothing.
  - A run that may still need recovery (`uncertain`, or `ready` and blocked by
    an unfinished apply) is what offers the recovery: never discard, forget or
    fail it, and never clear the block except by a recovery. It is saved as
    `uncertain`, so a restart offers it too. Nothing fails an `applying` run.
  - Only the coordinator removes runs from the list, and only those
    `protocol.removable` allows. Clearing names the runs the user was shown.
    Old `engine-<hash>` folders, in the workspace home and where 2.1.338.dev0
    kept them below the passwd home, are removed only inside the container, when
    no process names them and every process can be read. Stored runs stay.
  - `removed` records that the engine confirmed a finished run's folder is gone;
    otherwise a later coordinator tries again.
  - A reload fails a `ready` or kept run, which lets its results be removed,
    only on `artifact` or another head. Any other error is retried, each time later, up
    to an hour apart; a waiting screen brings the next try forward a little.
- **Factory screens approve only what was shown (`tui_orch.py`,
  `factory_tui.tsx`, `factory_tui_rules.mjs`, `factory_terminal_orch.py`,
  `web_manager_orch_panels.mjs`):** Untrusted text is drawn as text, never markup
  or control sequences, and cannot start a row of its own.
  - In `factory_tui.tsx` a row counts only once the renderer's drawn frame showed
    it, so no text there may wrap by itself.
  - Allowing and approving a plan need the whole text to have been on screen.
    Applying needs the same of the flagged files and objections (the dashboard
    requires its whole results window). Skipped rows stay unread.
  - Buttons that allow, approve or apply stay inert for 0.8 seconds after they
    appear or change. Studio never focuses one, and ignores key repeat and
    double clicks on it.
  - In both, another width starts reading over and another height alone does
    not: a phone's address bar changes the height on every scroll.
  - Apply stays confirmable with more than 100 flagged files: they are summed by
    folder and listed most pressing first, and the diff shows every file. Files
    whose content the diff leaves out are counted even when the list is cut.
  - No screen starts Factory to look: a stopped one is listed from its saved
    facts or said to be stopped, and only `g`, `n` or `s` on the `/factory`
    screens, Start Factory or a new goal starts it.
- **Factory alerts (`factory_alerts.py`, `factory_orch.py`,
  `factory_tui_rules.mjs`):** The coordinator decides, from each run's state and
  what waits for the user, also after its window has closed.
  - An alert is one of four fixed sentences. Never add a goal, title, run ID,
    agent name, path, command or anything else from a run, and keep the counts
    a window polls (`orch_alerts`) to the four numbers.
  - None for the user's own acts: stop, discard, what an apply or recovery left
    ready, a run `oc-box stop` ended, runs a restarted coordinator read back, or
    a closing coordinator. An unfinished apply alerts also while it closes or
    after a stop.
  - `orch_alerts` carries the coordinator's generation: a window compares counts
    only within one.
  - `notify-send` runs from its fixed path, root-owned and not writable by
    others, with fixed argv and only the Unix session bus, `XDG_RUNTIME_DIR` and
    locale in its environment; never start a bus. One attempt with a timeout, off
    the coordinator's lock, and no failure touches a run. Keep it rate limited:
    a program in the workspace can start runs.
  - `orch_alerts` never starts a coordinator or keeps one from idling.
  - The plugin only shows a toast and calls OpenCode's attention API; write no
    bell or escape sequence of our own, and no toast over the Factory screens.
  - The `factory_alerts` preference is read at each event and each poll, and a
    value that cannot be read is off. Tests inject the sender: none may reach a
    real desktop.
- **Factory engine starts:** Browsing never starts the coordinator, a workspace
  or the vault: `runs`, `status`, screen refreshes and tab visits only read.
  Listing models starts an engine, so only a goal form in use or `agent-models`
  asks for it, never a run list or run view. A running coordinator with a ready owner may
  start short-lived engines itself to reread `ready` results after a restart and
  to remove leftovers. An engine ends on end of input or 60 seconds without a
  ping, after any apply in progress.
- **Factory results are verified and written on the host**
  (`factory_writeset.py`, `factory_checkout.py`, `factory_gitstate.py`,
  `factory_orch_host.py`; see [the design](plans/factory-host-apply.md)).
  Everything in the container is hostile, the engine and everything below the
  project folder, `.git` included, while the host writes.
  - The engine only exports a result (`stage-export`). The host hashes every Git
    object itself and takes each old mode and object from a walk that starts at
    the base commit ID it already holds. File list, flags, blockers and diff are
    derived there; the engine's report may add the `ignored` and `git-hook`
    flags to changed paths, listed last, never remove one. Where the export
    leaves out old content, show the new content whole. Never show or apply
    anything else as the result.
  - A confirmation names the digest of the write set it showed (`write_set`), a
    head being only a name the workspace gave. The coordinator writes the object
    it holds, rechecked under the lock that enters `applying`; it never fetches
    the content again. A client without a digest must not apply.
  - The host runs no Git on a project. `.git` must be a real folder there without
    `commondir`; what is read from it goes through no link, with size limits,
    and never widens what is written.
  - Open every path one component at a time without following links and
    without crossing onto another mount (compare mount IDs: a same-device bind
    mount keeps `st_dev`; refuse where the ID cannot be read), never write into
    an existing inode, refuse paths below the container's mounts, and pin the
    root to the workspace's recorded filesystem identity. Never write
    through links, into `.git`, or into submodules.
  - Move originals and emptied folders only with a rename that cannot replace
    (`_move`); the host writer refuses a filesystem without one. No host-side
    move may replace, rollback and recovery included: `exact=False` is for the
    workspace's writer and its recovery only, and a rejected rename leaves the
    originals and the record in place (`stuck`).
  - Sync every folder a change touched, the backup folders included, before
    success is recorded and before recovery drops a backup or the record
    (`_sync`). Deletion-only folders and new ancestors count.
  - Never publish from the checkout: a file is written while unnamed
    (`O_TMPFILE`), recorded in host state, and only then linked without
    replacing. A set-aside file is restored only from a pinned descriptor, and
    only if it is the committed content or the file the running apply moved.
  - Where, and only where, the filesystem lacks `O_TMPFILE` (`EOPNOTSUPP` or
    `EISDIR` from a probe that writes nothing) may the workspace write instead
    (`stage-write`), and only with `ack_unprotected` for that request. Choose the
    writer before anything is written; never try the other after a refusal or a
    failure, and add no other fallback or named-file write on the host. Every
    surface offering apply must warn and ask for it, and none may remember it.
    The workspace's writer must refuse nothing the earlier releases' apply did,
    except that no Git or common folder outside the project is ever written,
    by apply or recovery (`_inside`).
  - Recovery names every path that does not hold what it held before, all of
    them, whether it finished or not. Names are compared and shown whole.
  - Take no hint from the workspace into a comparison: modes are strict, and
    CRLF conversion is decided from the files, named by the digest and shown.
  - Refuse, changing nothing, when HEAD moved, a merge, rebase, cherry-pick or
    revert is in progress, a changed path is edited, staged or obstructed, or a
    file cannot be replaced safely.
  - Compare names as filesystems that ignore case read them
    (`factory_result.folded_name`, `fs_path`, `fs_name`, `plain_path`), never as spelled:
    path refusals, repository-layout and link checks, review flags and
    required-check globs. The derive script in the sandbox repeats the rule.
  - After writing, read every written and removed path back and compare it with
    the files made and the approved content; anything else fails the apply.
  - Persist `applying` before anything is written, hold workspace admission, and
    never exit while writing. Any doubt is `uncertain`; never retry.
  - The journal is written to the host's Factory state before the first change
    and recovery follows only that; the copy in the Git folder has a state that
    makes older releases refuse. A journal with no host copy is theirs: recover
    it with the engine (`stage-recover`), never on the host, and then follow any
    record the host holds: the engine's word does not settle it. Rollback is
    uninterruptible, never replaces or deletes a later edit, leaves recovery
    incomplete while an original is missing, and reports every path that does
    not hold what it held.
  - Never delete or discard what is not proven: move a name aside before
    judging it, delete only in `_discard` against the record, preserve the rest.
  - Only nothing at a name means gone. Never read `NotADirectoryError`, or
    something else standing there, as absence (`_staged`, `_in_the_way`).
  - Keep the host record until `_discard` confirms the staging folder is gone:
    without it the next recovery would be the container's.
  - The host record saying `committed` is the only commit point. Nothing after
    it may roll back, and nothing is undone before the record says `applying`
    again.
  - Cap the distinct folders above a result's files, on the host and in both
    writers, before naming any: the number of proof records does not bound them.
  - Read a tree's file mode as Git does (100664 is 100644), both in the host's
    proof of the base commit and in what the workspace derives.
  - An unfinished journal refuses every later apply until the user runs
    recovery, which is safe to repeat.
  - The workspace can write the journal copy in the checkout and add to the
    staging folder. The host reads only how the copy begins (state and ID) and
    never parses it; the workspace's writer bounds every count, size and number
    in it before use; a staging folder with more names than an apply leaves is
    not touched further.
  - Claim no more than this: the workspace keeps write access to the project and
    `.git` before and after an apply, and check results and reviews are its own
    reports.
- **Studio Factory requests (signed kinds 24 and 25):** Kind 24 reads (the view,
  and pages of models, diff, check output and transcript); kind 25 is one write,
  or `connect`, which only starts the coordinator. Both exist only in full Studio
  with a session: refuse them for `--read-only`, `--send-only`, workspace-only
  and unattached launches, in the ingress and not only in the page. Kinds 20–23
  served removed workflows and stay refused.
  - `--ssh` launches (`--ssh-host` uses them) get the remote profile, decided on
    the host (`web_manager_orch`, `AttachedStudioOwner._factory_access`): any
    access other than `"local"` is remote.
  - Remote writes are the list `_REMOTE_WRITES`: approve a plan, answer, message,
    stop an agent, pause, resume, stop a run. Approval and resume let agents
    start. Never apply, recover, discard, delete, clear, shut down, start a run,
    retry, fix, move, verify or ask for changes to a plan, and never start the
    coordinator. A new action is refused until it is listed. Required checks and
    saved run reports are host commands: give Studio no action for them.
  - A local launch may delete one run the user confirmed (`orch_delete`). Studio
    never clears finished runs or shuts the coordinator down.
  - A remote answer is checked against the question as the coordinator holds it:
    `once` only for a planner's question, a permission or a Python or npm package
    (whose approval covers the rest of the run, as everywhere), `deny` for
    anything, never `run`.
  - By decision, answering a planner's question is remote, so whoever can use the
    view can steer planning. The answer stays bounded (`ANSWER_BYTES`) and bound
    to its question by coordinator generation, run ID and request ID: request
    numbers only count up within a generation. Keep the three together and never
    reuse a number.
  - The launch, never the page or the container, marks a remote answer or message
    (`via`; the `/factory` gateway refuses it). The timeline and the result's
    `said` list name the SSH view for it.
  - Whatever reaches an agent in the user's name is listed in `said`: a new such
    path calls `_told`. An entry is never cut: `TOLD_BYTES` holds the longest
    a request may carry once `visible` has escaped it, and what must be left out,
    over `MESSAGES` or `TOLD_TOTAL`, goes whole, oldest first, and is counted.
    A fix instruction that `asked` could not hold whole is refused. One with
    words is also the run's `ssh-answer` warning, on the run and apply screens,
    and `ssh-answered-v1.json` keeps that fact, not the words, across a restart.
  - The profile limits this view, not full Studio, and a hand-made tunnel to a
    local launch is not limited: never document it as access control.
  - `--ssh --port N` without `--ssh-host`'s port hints binds N and N+1 or
    refuses.
  - A request names this workspace (only a first view may omit it). Every write
    and page carries the coordinator generation the user saw.
  - Attempt a write once: a lost reply is `unconfirmed`, never resent. Studio
    never shuts the coordinator down and sets `source` itself.
  - Kind 25 may be up to 16 KiB, for a goal or message; do not raise the limit
    of other kinds with it. The browser rechecks that writing is still allowed
    after signing.
- **`history_recovery.py` / `history_reader.py` / `workspace_control.py`**: One
  bounded persisted-history snapshot after audited live timeouts: shell-only on
  native 2.2.6/2.2.7; shell/subagent on canonical stable 2.3.x. Never a live
  readiness waiver or native job cleanup. The shared 2.3.x profile checks
  durable job/recovery metadata before source/destination native history
  processing; image/unknown jobs, unknown forms, legacy background rows, and
  incompatible schemas refuse. Actual binary versions must match the captured
  exact patch on both sides; a shared series is not a patch-mismatch waiver or
  untested-future-native acceptance. Prereleases, modified/malformed identities,
  unaudited releases before 2.4 and other major versions refuse; 2.6 and later
  share the `2.x` profile.
- A new native table goes into the reader's `_AUDITED_2X_TABLES` and the
  change-detection worker's `known_non_history` only after an audit of what it
  holds (secrets included), whether native export and import carry it, and what
  fork, move and delete do with it. Until then `sync --persisted`, recovery and
  guarded purge refuse the store (plain `sync` reads a private copy), and a new
  table with a session or message column turns change detection off, so every
  sync exports every conversation.
  `tool_state`/`tool_blob` (2.7.0) cache offered tool definitions; export
  carries none of it, so change detection ignores them.
- Only inside one post-stop Reader export pass, a positive destination version
  probe may be reused for the same current runtime admission and rechecked
  pinned host descriptor/identity/digest, exact patch, and fenced environment.
  This never caches a `PATH`-selected binary or any destination path/store
  check, operation admission, deadline, or native destination operation.
  Detected contract/version incompatibilities give fixed-category guidance to
  update oc-box/OpenCode as appropriate, never a reset or state-downgrade
  bypass. Do not misclassify ordinary activity, timeouts, or cleanup failures as
  version drift. Never substitute normal manual-sync preparation or managed
  restart continuity. Require actual verified whole-container stop, immutable
  same-resource restart, stop intent/admission, and persistent uncertainty
  fences. Readers are unregistered/non-executing, with source/destination
  scheduler metadata and system-config refusals, one endpoint, unchanged checked
  exports and host verification, and separate cleanup. Pass-local export helpers
  require admission per request, bounded private framing, no restart/replay, and
  reaping/strict EOF before success. Transport reuse is post-stop only, never
  bulk work admission or destination writer reuse.
- Explicit `sync --persisted` is one Reader attempt on a positively verified
  already-stopped original container, with the same executable, source,
  destination, stop-intent, and cleanup fences. It neither prepares nor
  recreates resources and never falls through to ordinary sync on refusal.
- **Our own time limit must not leave the uncertainty fence:** history recovery
  and `Admission.start` set the fence immediately before `start` and clear it
  only after verifying the pinned container running. Both the `start` and that
  verification run under `history_recovery.fresh_budget`, never under what is
  left for the checks before them: 20 s each for recovery; 15 s and 30 s for
  guarded startup, whose verification makes one more engine read than those
  checks. The checks keep their own budget, so running out there refuses with no
  fence. A `start` or verification that fails, hangs or outlasts its own limit
  keeps the fence, and nothing retries it. On a very slow engine the admission
  lock can therefore be held longer than `stop`'s 45-second wait, and `stop`
  then returns nonzero.
- The ordinary quiet-source lease is separate. Its stock 2.4.0/2.4.1 admission
  requires positive pre-start stop evidence, the same immutable ordinary
  resource, and verified native process/cleanup. A missing database keeps the
  earlier standalone route. Never reuse a destination writer or skip checked
  exports on timestamp matches.
- A refusal about what the store holds (`HISTORY_COPY_CATEGORIES`: queued,
  scheduled or background work, execution claims, a leftover service
  registration, unrecognized layouts and the like) is answered with a private
  in-container copy, never by starting a server on the original. The original is
  opened read-only. Rows a server would act on or send from, stored credentials
  and linked-folder lists are removed from the copy, which is discarded with the
  lease. A helper that is killed cannot discard it, so every later history lease
  removes leftover copies; a live helper holds a lock on its own. System policy outranks the fence, so it is checked before and while a
  copy is open. System policy, an unsafe or missing file, identity and version
  refusals are never turned into a copy. The sealed purge read never uses one.
  Add a category only after showing that removing state from a copy makes it
  safe to open.
- Only a `sync` the user ran may omit unfinished replies, running shell commands
  and running compactions, and only once the workspace's processes are gone: a
  verified stopped source (a left-running, unowned container is stopped first), or
  the post-stop Reader of `sync --persisted`. Automatic recovery after a stop,
  live and exit-time passes keep them pending, and purge and backups never omit
  them.
- Preserve original client nonzero results and
  interruption/unconfirmed-completion warnings; only raw client exit 0 plus
  complete verified archival, recovery cleanup, and final stop may return 0
  after a live timeout. Unknown client status, partial/failure, or uncertain
  cleanup remains nonzero with retry-sync guidance; historical accepted exit
  records stay unchanged.
- The 2.3 foreground-interruption hint requires two complete validated busy
  pairs and only supported job kinds; it authorizes post-stop archival, never
  live export or job completion. Observed foreground interruption stays nonzero
  even when its persisted history saves. Ordinary expected 2.3 live-sync
  failures may route one guarded Reader attempt, not a second unrestricted
  manual launch. Preserve explicit compatibility/cleanup refusals and legacy
  routing. Require native queued-input/execution-claim non-consumption evidence
  and fresh focused external-host validation before publishing this extension.
  Never clear an uncertain start without verified transition completion, resume
  work, refresh credentials, create replacement resources, or infer host
  acceptance from local native/process fixtures. The focused host recovery gate
  is additional to the retained 42-check history/readiness runner, not a
  relabeling of it.
- **Interrupted subagent repair and post-shutdown dead-job cleanup (`interrupted_repair*.py`):**
  Live `oc-box sync --repair-interrupted` discovers both job-backed (`running` `subagent`)
  and jobless (`job_count == 0`) quiet idle leaf subagent children with unfinished
  `assistant-tail` messages while continuing to reject mismatched/corrupt job rows and
  active children/parents; deleting a child transcript remains an explicit, confirmed
  native API action (`DELETE /api/session/{child}`), never silent during sync or exit.
  The live observer never requires a database-wide unchanged generation, because
  unrelated sessions keep writing: a targeted check confirms its rows and last-message
  sizes unchanged in a second, newer read transaction. Discovery is one snapshot and
  authorizes nothing; every action re-reviews its target.
  Discovery looks messages up per session (`CROSS JOIN`); left to choose, SQLite
  scans every message first and overruns the deadline on a large database.
  Failed helpers are explained only with fixed host text for closed categories or
  whitelisted bridge messages, never their output.
  Strictly after a workspace container is positively verified stopped (outside the
  read-only Reader, never on `sync --persisted`, `cleanup-unverified`, or active
  runtime-safeguard), owning exits and non-persisted stopped syncs may run best-effort,
  fail-closed `interrupted_repair_jobs.auto_clear_stopped_orphaned_jobs()` to delete only
  verified dead `main.job` bookkeeping rows (`shell`, `missing-child`, or already-`settled`
  `subagent`) without touching `session_v2`, `session_message`, `session_part`, or any
  unfinished subagent session.
- **`session_terminal.py` & V1/V2 terminal behavior**: Native persistent V2
  session shell PTY client with authenticated WebSocket framing,
  resize/checkpoint replay, and `Ctrl-]` detach. Reuse the session terminal;
  never replace it with the mini chat interface. V1 `terminal` and
  `terminal --maintenance` are maintenance-only: no host credential/`pass_env`
  forwarding, OpenCode/auth/config refresh, startup profiles, or persistent
  shell history; preserve original container run state. Default V2 terminal
  joins the current session's actual persistent shell PTY and may coexist with
  TUI/web through same-user leases without changing lifecycle state.
  Browser/client processes must not inherit provider/vault values.
- **`plugin_compat.py` / `plugin_bridge.js`**: Bounded copied-V1-plugin
  adapters on native V2 plugin APIs. Keep host originals and V1 behavior intact,
  propagate refusal errors, and preserve attachments/structured output; reject
  unsupported hooks explicitly. Do not modify mainline tools or reactivate
  nested sandboxing. Clamp UTF-8 by bytes with whole-code-point slices;
  definition audits use primary-request JSON schemas. Configured local source
  files outside autoload directories still need adapters; only bridge explicit
  supported outbound-message/header semantics, preserving native media/reasoning
  and rejecting unsupported identity/order changes.

## Guarded lifecycle, devices, migration, and cleanup

- **No guard without a way out:** the guard cannot be switched off, and every
  removal of a guarded workspace opens the audited Podman store. Optional
  enrollment refuses where that store cannot be opened (`purge_blocker`). Never
  apply the refusal to an enrolled workspace or to a legacy replacement, which
  could then not start. Inspect Podman's runtime directory before running
  Podman, which creates or repairs it even for `--version`.
- **Never cut a Podman start or container removal off:** run it inside
  `_finish_despite_interrupt` (own session; Ctrl+C and hangup held, each bounded;
  one fixed line goes straight to descriptor 2, so a closed terminal cannot fail
  it). A held hangup at its default still ends the command without cleanup, like
  any closed window.
  Ordinary starts go through `_start_existing_container`, which first stops an
  `initialized` container; `stop_container` stops one too, because it holds a
  live process while not reporting Running. Never repeat an interrupted removal
  automatically: name the command that finishes it.
- **Hold the whole fenced transition:** guarded and recovery starts are held from
  before the uncertainty fence until verification has cleared it, because a
  guarded workspace cannot be started while it is set. The helper lives in
  `workspace_control` so that the pinned engine transport detaches inside it too.
  Guarded stop clears `initialized`; guarded start still requires a stopped
  container. A guarded workspace gets no by-hand removal advice. Removal in
  `guarded_purge.py` and `guarded_discard.py` is not held yet.
- **An interrupted package installation must repair itself:** Ctrl+C during
  `install_baseline` kills the package manager inside the container. Every
  `dependencies.baseline_install` command therefore first repairs what that
  leaves (dpkg's half-done transaction, zypper's stale PID lock, pacman's lock
  and half-written database entries), does nothing for it on a clean system,
  and never removes a lock while that manager runs. Fedora and Alpine are
  untested. Plain purge of a host-linked container that is not `ready` names
  `sync`; a standalone purge has no final sync and does not check.
- **Plain purge never discards unsynced conversations on its own:** whenever no
  final sync can run or it fails, keep everything unless `--discard-unsynced`
  was given; an interrupt is never treated as a failed sync. A successful sync
  is not enough: compare the main conversations in the private database with the
  ones sync covered, and keep everything when the two differ or the database
  cannot be read. `--delete-sessions`,
  `--all`, `--cleanup` and `--discard-guarded` are explicit deletions with their
  own confirmations.
- **Plain purge and a missing container:** never delete a private home volume
  that `sync` could still copy. With the container gone and the directory still
  this workspace's, refuse; do not recreate the container from inside purge.
  Only a record with no `ready` field and no recorded conversations never had a
  container; `ready: false` includes portable restores with a filled volume.
  Stale, taken-over and deleted projects are removable only with
  `--discard-unsynced` (or `--cleanup`), and purge then says no final sync ran.
  A slot workspace's `ready: false` is not proof either: skip the sync only when
  its home volume is absent or visibly holds no OpenCode data. Never start that
  container from purge; only guarded admission may start it.
- **`purge_projection.py` transcript entries**: Plain guarded purge authorizes
  deleting the private home, so an entry qualifies only when it is finished and
  everything it refers to is inside it. Add a kind or field only from captured
  native shapes that are identical in SQLite, in the export and after host
  import. Unknown and unfinished entries keep refusing; do not relax this to
  make a particular workspace pass.
- **`entrypoint_migration.py`**: Explicitly approved one-time host replacement
  of the exact stopped legacy passive command, only during owning guarded start
  and only before runtime enrollment. Preserve canonical names, the project, the
  same private home, and OS changes by default. The separate rebuild approval is
  available only after a positively verified snapshot failure; it discards only
  the old writable OS layer. Never start the old command, replace the volume,
  call purge, relax runtime floors, or rely on an unverified partial switch.
  Keep name changes recoverable by exact IDs and durable intent. Keep the
  original stopped and parked through positively verified passive startup and
  access to both mounts; only then authorize exact-ID retirement. Never use the
  parked container for startup or clear uncertainty to retry it. Keep the same
  verified local engine selection through the owning launch and cleanup,
  including after clearing the retirement marker. Carry that binding into the
  recovery Reader lease, its helper commands, and the owner's request and
  host-open workers; a thread does not inherit admission context. Never publish
  engine selectors in socket replies or forward provider secrets to the Reader,
  tab probes, or mount rechecks. Records targeting the removed
  `studio-graceful-init` conversion stay refused (`graceful_pending`); never
  adopt, retire or clear them.
- **`guarded_devices.py`**: Narrow owning admission for previously registered
  direct accelerator/render character nodes and the exact `/dev/kvm:rw` binding.
  Keep workspace devices out of isolated native preflight. Require local
  rootless overlay inspection, declared Podman Specgen devices, and effective
  OCI bindings once booted; do not trust saved create argv alone. A staged
  replacement suppresses ambient device defaults only during its create, refuses
  existing overrides, and retains exact node identities and the original
  container through passive access checks. No device I/O, host policy changes,
  broad mapping forms, or Reader eligibility expansion. Attach/relay/stop stay on
  the verified local engine, with stop independent of device availability.
  Synthetic device tests are not hardware acceptance. Stopped inspection may
  tolerate only missing generated hostname/hosts/resolver/containerenv binds at
  the exact container's verified Podman run-root paths; do not ignore other
  missing bind sources, missing device nodes, symlinks, or missing evidence on a
  running container.
- **`guarded_discard.py`**: Explicit `purge --discard-guarded` with one exact
  reviewed workspace and fresh typed controlling-TTY confirmation. No startup,
  sync, auth, forced removal, fence clearing, project removal, or host archive
  removal. Keep the original active registration and fence in place after
  verified resource disposal. Empty alternate storage does not establish
  absence; incomplete or unverified outcomes stop the pass and do not authorize
  a retry or startup.
- **`podman_config_layers.py`**: Only the checked local Podman 6.2.0 and 6.2.1
  disposal profiles. 6.2.1 was admitted because its `cmd/`, `libpod/define`,
  SQLite state and vendored storage/common modules match 6.2.0; repeat that
  comparison before admitting another release. Snapshot standard packaged/site/user configuration and drop-ins,
  following its audited lookup and merge forms. Guarded disposal resolves and
  pins concrete store paths, reads only the existing `DBConfig` row, and checks
  the current kernel boot marker before opening the native runtime. Use sealed
  options and explicit roots with native readback; never initialize or refresh a
  missing runtime from disposal. Keep config values private; unsupported
  overlays, overrides, and ambiguous routes refuse.
- **`stale_cleanup.py`**: Host-only `purge --cleanup` discovers registered paths
  with positively missing leaves on their original filesystem, not missing
  markers, missing containers, or size-scan failures. Require one fresh typed
  review of the batch and recheck each subject under its locks. Remove only
  exact stopped canonical containers and unused private homes on the verified
  local store; never start, stop, sync, access native history, prune, or
  force-remove. Incomplete restores/conversions and surviving guarded resources
  stay active; a metadata-only retirement describes absence in the selected
  store, not proof about every store. Move the registry intact without
  overwriting retired evidence; never read or rewrite its archives. Stop intent
  creation/publication and retirement share a short gate independent of
  admission and history ownership; do not make explicit stop wait for history.

## Host file bridges, drops, clipboard, preview, and TUI add-ons

- **`sharing.py`**: Experimental host-only foreground live read/list/image tools
  through native V2 client-MCP. Require explicit disclosure consent and a
  verified existing workspace lease; no mounts, listener, staging copies, saved
  MCP config, credential refresh, or automatic regrant. Keep
  pinned-root/`openat2` confinement, special/link/protected-path refusals,
  bounded private pipe/WebSocket I/O, and fixed errors. Disconnect is not recall
  of disclosed data. Native/offline checks are not host acceptance.
- **`attachments.py` / `attachment_io.py`**: Explicit host image snapshots and
  session-bound, expiring, one-use native client-MCP grants, or direct native
  image input through stdin-only private admission. Remote path proposals are
  never authorization: broker mode requires independent per-image host TTY
  consent, including uniform denial for missing/protected/special paths.
  Preserve pre-consent descriptor pinning, response backpressure, and no
  automatic regrant. Keep the native TUI/container boundary unchanged; there is
  no public transparent host-drop interceptor. Native queued input is not a
  composer draft or an inactivity guarantee. The broker admits eligible stable
  V2 only after a verified ClientMCP handshake on the existing authenticated
  private owner. Keep direct queue admission limited to tested scheduler
  semantics (`DIRECT_RELEASES` fast-path or container-side isolated behavioral
  probing via `probe_direct_queue_capability` verifying `resume: false` inbox
  queuing without activation or context drain, preserving guarded
  `/proc/<self>/fd/<n>` executable pins); API declarations alone do not prove
  `resume: false` behavior. Refuse observed staged reverts and document the
  residual native check/admission race; no host acceptance follows from offline
  probes.
- **`host_drop.py` / `host_drop_input.py` / `host_drop_io.py` /
  `workspace_preferences.py`**: Native TUI input bridge, enabled by default per
  workspace on supported clients. `workspace_preferences.py` stores private
  host-only future-client policy beside workspace metadata under a separate
  lock; never mutate owner metadata, unlock, launch, or live-toggle a client
  from `preferences`. Explicit startup overrides persist; automatic
  unsupported-client mode skips importing, explicit enable remains strict, and
  corrupt/unsafe preferences refuse. Qualifying pathname pastes authorize
  imports anywhere in that connection, not proof of a physical drag/composer
  focus. Only host stdin or terminal-offered structured drops select sources;
  never add model/MCP/prompt-text triggers. Keep opaque terminal replies,
  UTF-8/C1 boundaries, and fail-closed framing. Konsole and Windows Terminal
  on the standard WSL 2 kernel are pathname-paste-only. The Windows Terminal
  pathname profile admits only translated drive paths under `/mnt/<drive>/`.
  Only the known
  Kitty profile reserves its audited C0 OSC 72 wire traffic; do not claim a
  generic C1-output sandbox. Unknown/ambiguous host compatibility markers
  refuse, but markers are not authentication. Preserve valid graphics/keyboard
  traffic; unsupported output framing limits fail closed. Graphics support is
  not DnD support. Stream only bounded whitelisted snapshots into a pinned
  private container temp root; never synthesize Enter or native prompt
  admission. Native TUI/server/plugins stay container-side. Cleanup is bounded
  best-effort, not recall or isolation from other workspace tools, and crashes
  can retain staging/history/provider/backup copies. Default relay behavior and
  the independent-confirmation broker remain unchanged. No host acceptance is
  established by synthetic parser/process/native checks.
- **`host_clipboard.py`**: Opt-in host PNG/copied-file clipboard reader.
  Workspace `ui-preferences.json` saves future-client clipboard/symlink booleans
  under the independent host preference lock; absent clipboard choice means OFF,
  absent symlink choice means ordinary following. Explicit native start/reset
  `--host-clipboard` / `--no-host-clipboard` choices persist, including on
  additional clients without owner restart/unlock/config refresh; existing
  clients never live-toggle. Saved enable skips unsupported terminals/native
  V1/missing desktop helpers without clearing policy; explicit enable remains
  strict. Web, terminal, manager, sync, and informational commands ignore saved
  policy and reject startup flags. `preferences --host-clipboard on|off` and
  `--host-clipboard-symlinks on|off` never launch/unlock/discover helpers and
  work without a TTY. Store only booleans, never helper paths or clipboard data;
  host-only preferences are not restore authority. Discovery never reads; only
  the dedicated top-level host shortcut may call the bounded desktop helper.
  In a direct Windows Terminal WSL 2 client, allow WSLg's bounded RGB bitmaps
  only after the normal typed-file and PNG choices. Convert to opaque PNG in
  memory without a Windows executable, extra reads, or forwarding BMP metadata.
  Typed local URI lists reuse the existing pinned host-drop source guards; type
  discovery is not proof of file-manager provenance. Clipboard file sources
  follow ordinary symlinks by default; `--host-clipboard-symlinks` /
  `--no-host-clipboard-symlinks` save the future-client choice and require
  effective clipboard enable on native start/reset.
  `preferences --host-clipboard-symlinks on|off` is independent and can save the
  future choice even while clipboard is OFF, without runtime checks. Keep strict
  choices through clipboard disable/re-enable; never silently revert to link
  following. Keep this link-following exception out of normal drops and live
  sharing. Validate selected and canonical protected paths; use kernel
  `NO_MAGICLINKS` `O_PATH` selection and match the strict export against its
  still-pinned descriptor before reading. Never use `Path.resolve` followed by
  an unbound reopen as source authority. Copy-to-shortcut link retargeting is an
  accepted disclosed tradeoff, not immutable source consent. Imports always
  copy, never move/cut or modify the source/clipboard. No background polling,
  model/output/MCP triggers, arbitrary `text/plain` requests, unsafe fallback,
  socket mounts, listeners, or automatic Send. Preserve ordinary `Ctrl+V`,
  file-drop opt-outs, and the helper's desktop-only environment. Synthetic tests
  are not desktop/native composition acceptance; keep host checks minimal.
  Refusal markers may include closed fixed categories only, never raw errors,
  clipboard data, or host paths; missing/strict-linked/private denials stay
  uniform. Host drop/clipboard eligibility covers valid native 2.x releases
  rather than an exact patch allowlist; retain private-client, transfer, and
  terminal contract refusals. No public API proves future composer attachment
  behavior; do not reuse this eligibility policy as a shortcut for unrelated
  compatibility guards.
- **`file_preview*.py` / `file_preview_tui.tsx` / `file_open_formats.py`**:
  Experimental host open, per stable native V2 TUI CLI selection. Native
  capability checks, not a minor-version allowlist, govern renderer setup. Only
  verified fresh GitHub installations get an automatic default, never a
  markerless upgrade, wheel, source checkout, or restored workspace. Keep the
  owner-bound installation record out of archives. A saved host-only workspace
  choice takes precedence over that default, but not the current launch flag.
  Saving or restoring data never changes a live client. Require a fresh matched
  Ctrl-click from host terminal input (Alt-click in direct Windows
  Terminal on WSL 2) and native assistant link hit-testing at press and release.
  A hook startup acknowledgement is compatibility evidence only. Windows Terminal
  Alt-click can carry OpenTUI's selection flag even without movement; require the
  exact native press and release and the independent stationary host gesture.
  A drag-state refusal may warn on a verified release, never substitute it
  for a matching native press. Child output must not independently grant file
  opens. On WSL 2 the mount check's Podman queries skip `PATH` folders on
  Windows drives; searching them made each query about a second and overran
  Studio's deadline. An opener still running after the wait is left running, never
  killed or refused: without a desktop environment `xdg-open` returns only when
  the viewer closes. Studio reports it as unconfirmed; the terminal records
  nothing, so a later failure of that opener is not reported. Filter `PATH` only
  when the same absolute `podman` is still found, and never leave it empty. Validate
  mount/descriptor boundaries, bound each read and transfer, and
  open only verified private PNG, text or static HTML copies. Markdown is one of
  the text copies: never hand it to a Markdown viewer, or try to clean it for
  one, since viewers read it too differently. The terminal
  offers the same text types as Studio, as `.txt` copies; keep the two lists
  equal. Beyond `.txt`, Markdown, HTML and PNG it opens them from the project
  only: the container home holds sign-in files under ordinary names. `file_preview_io.is_sensitive_path` is the one list of secret-looking
  names for both. It runs inside the container for the terminal, so it guards
  against a link, not against the container. Avoid
  clipboard coupling, active HTML, arbitrary protocol dispatch, and mainline
  patches. Native PTY evidence is not physical Yakuake/Podman acceptance.
- **Studio container image previews**: A trusted click in full live Studio can
  request a PNG from the verified running container's own filesystem or its
  verified private home volume. Check the same owner and container start before
  and after the bounded read; refuse symlinks, unverified mount crossings, and
  sensitive paths. Normalize PNG bytes before answering the signed preview.
  Container previews do not grant host file opens.
- **`activity_timeline_tui.tsx` / `activity_timeline_events.mjs`**: Optional
  native TUI add-on using the public dialog API and cached message metadata.
  Let OpenCode own Escape and focus restoration; close the dialog if its
  session changes.
  `addon` lists defaults or saves a host-only workspace switch; it never mutates
  native config, starts a workspace, or changes running/attached clients. Load
  it only for opted-in future native TUI owners. Never change model input or
  history, or add server hooks. Distinguish tool call creation from native
  invocation and never substitute completion. Use a best-effort capability
  check, not release pins. Add-on loading, rendering, or missing assets must not
  prevent ordinary startup or relax unrelated runtime guards.
- **`inline_timestamps*.mjs`**: Independently opted-in stock native TUI display.
  Add only owned, noninteractive labels inside positively identified main
  transcript rows. Match the current session's exact prompt or tool IDs,
  confirmed whole-message anchors for delivered completion notices, or the
  exact native anchor of a completed assistant message's last nonblank text
  part. Use the notice's recorded time or the reply's recorded completion time.
  Never match rendered text, ordinal positions, enclosing assistant IDs, or
  groups. Bound renderer/cache traversal, remove only owned nodes, and leave an
  unfamiliar or ambiguous layout alone. Do not patch OpenCode, alter model
  input, or add server hooks.

## Studio browser terminal

- **Input** comes only from the user's own keyboard, composition and paste
  events in the focused input box. Chromium leaves `compositionend` untrusted:
  accept it only for text the composition's trusted events showed. Nothing is
  replayed. Keys wait, in order, while earlier input or a resize is in flight.
- **Clipboard:** read only what a paste event carries; write only inside the
  user's copy event. Terminal output never reaches it (OSC 52 stays filtered).
  The host turns pasted line ends into Return, removes other control characters
  except Tab and adds the bracket itself.
- **Lifetime:** 30 minutes without input ends an attachment; output and resizes
  do not restart it. No other timer closes an attachment before the Studio
  admission ends. Revocation and failed authority checks still close it at once.
  Deadlines on a single stalled step stay in seconds, not milliseconds, so a
  loaded computer does not close a terminal.

## UI state reporting and web sessions / attachments

- **`ui_state.py` / `ui_state_*.js`**: Public-SDK container TUI/server/RPC
  reports, installed only during normal eligible V2 owning preparation, never on
  attach. Canonical stable native `2.x.y` is eligible, not proof of SDK
  compatibility. Require a compatible protocol handshake, matching generation,
  identity verification through the same private service, and a snapshot
  recheck. Incompatible responses leave reports unavailable, without refreshing
  an attached owner. Keep exact routed children separate from active root
  membership. Custom client IDs are cooperative metadata, not attestation or
  host authority. Prefer the fresh owner even when blurred; missing, expired, or
  ambiguous reports never justify focus guesses. Bound receipt freshness, retain
  sequence/release high-water history through expiry, and fail closed at
  capacity without evicting replay protection. The optional `tabAction` RPC
  event (`open`/`close`) forwards only to the verified fresh `owner-tui` or
  unambiguous `single-tui` with `tabsEnabled === true`, matching generation and
  exact client ID; native TUI remains the sole writer of tab state and `close`
  never archives or deletes a session.
- **Live Web Studio chat extensions (`web_studio_commands.py` /
  `web_manager_slash.mjs`)**: Served and dispatched only in live full mode
  (`auto_panels=True`, neither `--read-only` nor `--send-only`) over signed
  `/oc-box/studio/chat` opcodes `12`–`14`. User-authored prompt, slash-command,
  shell, `/btw`, and session-title payloads cross private stdin
  (`api_post_stdin`), never argv; mutating command/draft sends obey and latch
  the fail-closed `_chat_send_blocked` uncertainty fence; responses stay bounded
  under `_CHAT_REPLY_MAX` (512 KiB). Studio "open on host" follows the saved
  `host_file_open` choice, else the terminal's inherited policy
  (`effective_host_file_open`), fixed when Studio starts; a later "off" applies
  at once. A terminal client's launch flags do not apply to Studio. It stages a
  file only after the same project/home mount verification and all-container
  mount inventory as the terminal opener; refuse when either is unverified.
  Unless `host_file_open_podman_args` is off, both openers admit `--podman-arg`
  workspaces and their extra mounts, with a caution; the terminal's in-container
  reader still refuses to cross into them. Configured mount sources do not prove
  what is mounted (Podman re-resolves bind sources at each start), so
  `host_export_mounts` must also read `/proc/<pid>/mountinfo` of every
  container that is not positively stopped and refuse one whose mounts cover the
  staging folder; an unreadable table refuses. Overlay upper folders are
  reported as text, so also refuse a chosen `upperdir` (not Podman's managed one)
  that a container can redirect. Do not judge the mount table's overlay entries
  for that: a mounted home folder brings Podman's own overlays with it.
  The mount table is the container's own view and can be narrowed, so
  `host_file_open_strict` (off by default) also refuses any source or overlay
  lower folder of a running container that a container could redirect. An
  overlay whose folders Podman does not report (fuse-overlayfs) is always
  refused. Restrictive choices apply to a live
  client at once; permissive ones wait for its next start.
  Persisted Web Studio dashboard preferences
  (`web` key in `ui-preferences.json`) remain strictly validated and separate
  from `BOOLEAN_FIELDS`.
- **Live Studio Questions**: Project only native question forms in the selected
  session, using the existing verified transcript peer. Signed opcode `16`
  requires live full mode and a fresh pending-form check for the same selection.
  A failed refresh disables question actions without discarding the local draft.
  Answers use the private HTTP tunnel; a lost mutation receipt fences another
  send or form action. Native permission requests and unrelated form types use
  separate workflows.
- **Live Studio transcript history**: Load earlier messages on demand through
  a separate signed, session-scoped read. The gateway issues a continuation
  for its verified session and preserves the exact message boundary when the
  byte cap trims a native page. Keep loaded pages separate from the live
  refresh and discard them on a selection or transcript revision change.
- **Live Studio queue**: Full Studio reads bounded summaries of the selected
  session's native inbox on its own signed read slot. Queue actions recheck the
  exact selected session and pending row on the ordered action path. Undo
  reserves an empty, session-bound draft for exact plain text and restores it
  only after a checked native cancellation event; a DELETE acknowledgement
  alone can mean delivery won the race. Unconfirmed actions are not retried.
- **Live Studio limits**: Apply explicit CPU, memory, or PIDs changes through
  the verified manual actuator for the attached container generation. A PIDs
  decrease must stay above the verified live task count. Keep the pending
  update fence and return only read-back limits as a successful receipt.
- **Live Studio selection**: Keep the composer bound to the session confirmed by
  a transcript response. A lost or mismatched selection receipt blocks session
  send and command actions until the user selects a verified session again.
  Full Studio refreshes use one independent read slot per signed projection,
  with replay protection and a current owner check. A selection change
  invalidates old session-scoped reads. Status and rail reads can continue
  during the switch. Keep writes on the ordered action path and keep waits on
  read reply sockets outside the shared possession lock.
  An admitted read's deadline can close its exchange without shortening the
  owner observation budget or revoking the listeners.
  An ordinary attached launch checks verified live terminal tabs before the
  owner's remembered session. Fallback selection uses the same active-root and
  directory checks as pairing. The initial rail read can run alongside the
  transcript; rail refreshes do not change the confirmed session or its draft.
- **Studio has one path**: `oc-box web` attaches to a running workspace or runs
  as its foreground owner (`web_studio_attach.py`). The installed Studio path,
  with its own guest owner and replacement runtime, was removed; do not add
  another owner type. `oc-box start` makes no Web Studio conversion offer; live
  Studio borrows the host terminal through `studio_init_offer.terminal()`.
- **Local Studio pairing**: Redeem once under the verified owner lease. Live
  Studio confirms the native pairing without mounting or serving the native web
  app, in every mode: the server has no code that mounts it or routes its
  page, asset, API, send and selection requests. `--read-only` and
  `--send-only` once embedded it as Original OpenCode; do not bring that back
  without a reviewed design. For native releases returning a JSON pairing token,
  keep the native token server-side and issue a listener-local HttpOnly cookie.
- **`--send-only` Send and a pending undo**: OpenCode commits a staged revert
  when it admits a prompt. Re-read the session under Send admission, just before
  the POST, and refuse when a revert is staged or that cannot be told.
- **Saved tab membership (`native_tabs.py`, `workspace_service.py`)**: No private
  native-store seeding, asset patches, or nested wrappers. Preserve
  authenticated `/auth/` routing and native cookie/Origin checks.
  Explicit session selection wins; fresh reports supply ordered membership and
  exact selection. The web-only saved fallback attempts the pinned private
  native tab layout on canonical stable `2.x.y`, rechecks state, and
  verifies displayed IDs through the same private service. It never indicates
  focus, guesses a path/session, or substitutes history. OpenCode 2.6+ uses a
  file keyed by the exact private server URL; the normal owner keeps that
  loopback URL stable across launches. Never enumerate remote tab stores or
  create a native service registration to influence the storage key.
  Refusals retain the existing unavailable behavior and native Home
  option. Keep the exact automatic startup allowlist. On other
  stable V2 releases, attached clients may select an open root from a fresh
  report with tabs enabled from the exact owner TUI, verified through the same
  private service. That report does not replace the owner's saved binding.
  The separately qualified 2.6.7 and 2.7.0 attachment fallback can replace an ineligible
  published default with the first saved-tab root verified by the same service.
  It cannot replace native Home, supersede a usable live report, or update the
  owner's published binding.
  Keep history, recovery, sharing, and authentication guards independent. Public
  SDK and private layout compatibility are not established for all 2.x.
- **Web manager authority (`web_manager_*`)**: Treat the unmodified native
  iframe, rendered content, other local origins, and container output as unable
  to exercise host authority. A different path, an `HttpOnly` cookie alone, or a
  message asserted by native content is not isolation. Verify native pairing and
  liveness through the original private service; never copy native credentials
  into manager storage or accept `postMessage` as native authentication. Do not
  weaken native `Host`/`Origin` checks or write native browser storage. If safe
  handoff fails, keep privileged routes off; do not make a same-origin
  exception.
- **Web manager requests**: Define closed request schemas and result/status
  categories for each domain, not a host-command runner, generic native API
  proxy, or arbitrary Podman, path, environment, session, or config parameter.
  Resolve opaque target IDs on the host. Require exact origin/authority, CSRF
  protection as applicable, bounded bodies, queues, deadlines and concurrency.
  Keep reusable credentials and terminal bytes out of status, URLs, logs,
  journals and diagnostic bundles. The one-use native code stays on its pairing
  path. Close and reap exact workers on detach, stop and page loss; do not claim
  a native job stopped because an HTTP/WebSocket client disconnected. Guard
  history sync and stop with the existing lifecycle rules and preserve
  uncertainty. Reuse the existing validators and backend policies; do not scrape
  the Textual screen or make Textual a required import when running ordinary
  `oc-box web`.
- **Web manager session-tree delete**: The native recursive DELETE is not an
  atomic compare-and-delete. Another native client can link a child after the
  last check; a child created and deleted entirely in that window cannot be
  detected by inventory comparisons. Do not claim atomic scope confinement on
  this native contract. Missing, invalid or ambiguous acknowledgment, authority
  or inventory after admission is uncertain, and an admitted delete cannot be
  replayed. A recent page, even one reporting no earlier rows, does not prove a
  complete cascade across native session locations and cannot authorize
  deletion.
- **Studio loopback ports**: owned sockets have `SO_REUSEADDR` off, which is
  checked, except inside the `bind` and `listen` calls (`_reusing`), so nothing
  can share a reserved port and a port with a listener is refused. Accepted
  connections have it on, so that an ended session's `TIME_WAIT` does not keep
  `--port N` from the next one; `preflight_port` binds the same way.


## Vault, credentials, and secret prompts

- **`vault.py` / `credentials.py`**: Optional encrypted host vault and
  names-only per-workspace credential policy.
- Vault values and passphrases never belong in argv, logs, project files,
  registry metadata, plaintext temporary files, or host `os.environ`. Keep the
  optional crypto dependency lazy for default installs. Maintenance and
  informational commands never unlock.
- V1 retains legacy env-file defaults (saved vault mode on V1 uses legacy env
  forwarding without global unlock). V2 without an explicit policy is global
  vault-first, selecting all current encrypted entries on each new owner
  (including the first launch); never save an automatic name list. It replaces
  ambient suffix/`pass_env` forwarding when a vault is present, with env-file
  fallback and setup guidance only when no vault is present (never automatic
  installation/config or JSON-secret import).
- Preserve supported native OpenCode saved/OAuth credential refresh and copying
  in every mode: global mode governs env-variable entries, not structured OAuth
  records. Suppress legacy ambient token/env overrides, including
  `OPENCODE_AUTH_CONTENT`, in configured global mode while retaining native auth
  integration. Never import plaintext `opencode.json` secrets or rewrite them
  into the vault. Existing copied/container config/auth secrets remain
  independent; mode changes do not revoke credentials.
  Restore records `restored_from.strict_credentials`
  (`credentials.strict_restore`), and only those workspaces get two exceptions:
  `vault` never falls back to `env` (V1, `--no-vault`, absent vault), and mode
  `none` neither reads nor copies a saved host login
  (`credentials.withholds_logins`) until the policy is approved at restore or
  another mode is saved. Never backfill the mark: earlier restores may rely on
  the old behaviour and already received logins. Releases without it read only
  the presence of `restored_from`, so after a rollback they load and launch such
  an entry without the exceptions.
- What is copied (saved logins, secrets typed into host config) follows the
  saved policy (`credentials.policy`); only what is forwarded (environment and
  vault values) follows `credentials.effective_policy`. An absent vault must not
  strip what an approved or saved choice copies.
- Empty initialized vaults unlock and deliver no vault entries. Wrong
  passphrases, corrupt configured vaults, missing crypto, and wrong/missing
  selected credentials must abort before setup/reset deletion, never silently
  fall back. Explicit old env/selected vault policies remain intentional
  overrides. Vault mode refuses nonempty per-name lists; switching selections
  requires `--credential-mode vault --clear-credentials`.
- V2-only `--no-vault` is ephemeral for one owning start/reset/web invocation,
  skips vault entries while retaining explicit env constraints, and is refused
  on attach and unrelated commands. Attach never unlocks or refreshes. The
  vault/passphrase are never mounted; delivered values remain readable by the
  agent/tools in private container environments. Plain host
  `opencode --standalone` uses native host env/auth, not the oc-box vault;
  oc-box continues to own its private foreground V2 workspace service.
- **`secret_prompt.py`**: Controlling-TTY masked input, explicit value reveal,
  and safe terminal restoration. Never reveal passphrases or accept non-TTY
  fallback. Secret values may be deliberately revealed only in the interactive
  host prompt; start every field masked, keep passphrases masked, and document
  recording risk.
- Vault/backup new-password minimums default to 8 characters, configurable
  separately in host config or by `--min-passphrase-length` (`8..1024`, 1024
  UTF-8-byte cap). Enforce creation policy before unlock/lifecycle changes;
  never reject existing unlock passwords against a newer creation policy. `age`
  passwords go only through a private echo-disabled PTY, never argv/env/files;
  preserve standard `age` format.

## Encrypted backups and host migration

- **`backups.py` / `backup_crypto.py` / `backup_archive.py`**: Host-only
  encrypted backup/restore using established `age` streaming encryption, no
  plaintext archive staging, fresh restore IDs, and no archived privilege
  reactivation. Unpacked envelope components are ciphertext only and can be many
  gigabytes, so they go to `/var/tmp` unless the user set a temporary directory. Restores retain original internal project paths via
  `container_project`; host destinations, physical identities, and resource IDs
  are fresh, not DB path edits. Workspace-only backups record credential
  modes/policies but exclude the global host vault and outside env files.
  A restored workspace stores credential mode `none`, on 1.x and 2.x, unless the
  user approves the shown archived mode and names (terminal phrase or dashboard
  review). Never fall back to the launch default, which would give the archive's
  container the vault or ambient tokens.
  Persisted workspace config/auth may still contain secrets. The
  explicit `--host` component can carry the encrypted vault unchanged, with the
  original passphrase still required after restore.
- **`session_backups.py`**: Encrypted bounded native V2 history, separate from
  full/portable workspace archives. Plaintext/key material stays in memory;
  no-overwrite `age` envelopes, quiet source checks, fresh IDs, and cleared
  privileges on restore. Verify native GET/export/inventory, report honest
  partial-import recovery IDs, and never infer success from native conflict exit
  zero or automatically roll back by deleting unknown sessions. Session import
  transcripts must use native stdin, not argv; retain explicit source/service
  and process-local ownership checks.
- **`host_backup_payload.py` / `host_backup_restore.py` /
  `host_backup_auth.py`**: Explicit CLI and reviewed dashboard host migration
  component. Preserve bounded exact file bytes, read-only no-follow capture, the
  already-encrypted vault, and independent native OpenCode consent. No host
  configuration writes from workspace-only restore. Never restore registry
  identities, an archived host database, external paths, or plaintext archive
  staging. V2 credentials come from an explicit native export and are verified
  in an isolated tmpfs-backed native store before publication to a reviewed,
  absent host database. Stable native 2.x uses fresh-store behavior checks, not
  a patch allowlist or live history recovery policy. Refuse unexpected persisted
  work. No joins to the live host service, silent overwrite, or cross-filesystem
  transaction claims. Dashboard switches select a plan only; use the existing
  private backup PTY and authenticated metadata review, and require the explicit
  trust phrase for native restore. Review and recheck private export file
  identity without carrying its contents on the dashboard protocol, stdout, or
  clipboard.

## Installation, updater, packaging, and plain-host plugin tools

- **Installation folders and the host OpenCode program** follow the history rule
  for group write (`host_file_open_policy.writable_by_others`); never add a bare
  `0o022` refusal for them. The installer masks group and other write itself.
- **`install.py` (under `src/oc_box/`)**: Copies the launcher to
  `~/.local/share/oc-box` and creates `~/.local/bin/oc-box`.
- **`installation.py`**: Staged immutable installed copies and launcher
  activation. Activation also removes root links to files the new release no
  longer ships, and only links whose target is exactly `current/<their name>`.
  Rollback recreates the links for the files the chosen release actually has,
  and only where nothing exists at that name.
- **Project folders never supply host programs.** A container can write its
  project, so the wrapper (`host_file_open_policy.launcher_bytes`) names a
  recorded base interpreter absolutely, falls back only to `/usr/bin/python3`,
  and never searches `PATH`. `host_environment` drops relative and project
  `PATH` entries, temporary-folder variables, XDG folder settings and Python
  hook variables before `entrypoint()` or the installer looks anything up (an
  empty, relative or project XDG folder setting always means the default); `install.sh` has the shell
  equivalent, using only builtins and `readlink` by full path. Both follow one
  link at a time: a link inside a project counts even when it points outside.
  Add any new fixed tool name to `_HOST_TOOLS`. On WSL 2 the Windows drive
  folders leave `PATH` before these checks: each check there is slow, and
  searching fewer folders cannot admit a project. Only browser and ssh children
  get the Windows system folders back (`with_windows_bridge`): only those
  directly under a drive that then pass `_safe_entry` like any other folder. Run oc-box's own code again with
  `host_environment.ISOLATED`, and refuse new workspaces with `shared_folder`. A new release under an earlier
  wrapper warns and never rewrites it, because the private vault/TUI packages
  belong to the installing interpreter. Verification accepts byte-exact wrappers
  only: the current template or an earlier one. Rollback reads `LAUNCHER_MARK` in the target release and
  writes the form that release can verify. Change `LAUNCHER_FORM` with the
  template, and never change what `_snapshot` hashes into the activation token
  that an older updater passes to a newer installer.
- **`updater.py` / `install.sh`**: Public GitHub upgrades and one-line
  bootstrap. Updates fetch the fixed public HTTPS upstream anonymously with
  sanitized Git configuration/environment. Never reuse publishing/provider
  credentials for downloads. Keep automatic updating opt-in, preserve running
  release copies, workspaces, and source checkouts, and do not self-update from
  inside a container.
- **`pyproject.toml` / `setup.py` / `.github/workflows/publish.yml`**: Python
  distributions with an isolated `oc_box` namespace, resources, public versions,
  source metadata, and selected PyPI releases via Trusted Publishing.
- **`tools/check_prior_validation.py`**: The only way a publish run skips the
  source, distro and CodeQL jobs. Keep it fail-closed: same repository, workflow
  and commit, latest started verdict, every job passed, no unfinished run, first
  attempt only, six hours, checked again before anything irreversible. Downstream
  jobs accept a skipped job only when it says `reused`, never rely on the implicit
  `success()` below one, and every dependency audit in a skippable job runs again.
  See
  [reusing validation](release-security.md#reusing-validation-when-publishing).
- **`tools/check_security_scan.py`**: Only the maintainer approves a release
  advisory acceptance, a rule the code cannot check. Acceptances fail closed:
  exact match, at most 14 days counting both ends, and no fix in the public
  records and releases; never trust `pip-audit`'s `fix_versions` alone. The
  `candidate` job lists the required IDs once, before any audit. `publish`, which
  holds `id-token: write`, never checks out or runs repository code: it compares
  that list with the release notes inline and refuses a missing or expired one.
  Keep the module stdlib-only and standalone; the artwork job extracts it on its
  own. See
  [accepting an advisory](release-security.md#accepting-an-advisory-with-no-fix).
- **`tools/migrate_host_plugins.py` / `tools/host_sandbox.js`**: Opt-in
  plain-host V2 profile preparation; never edit originals or reuse container
  sandbox opt-out as host protection. Mocked runtime tests are not real sandbox
  validation.
- **`tools/port_host_plugins.py` / `tools/native_plugins/`**: V2-only
  normal-host plugin audit and explicit native replacement. Keep unrelated
  config/data intact, take one private safety snapshot, refuse unknown
  implementations/overrides, and never treat an inactive plugin as proof of host
  sandbox enforcement. Native host allow/deny write and network probes are
  accepted before and after reload; background cleanup remains a separate host
  check. Do not generalize this shell-tool sandbox to native file tools, MCPs,
  plugin processes, or session PTYs. Runtime reset retains `getConfig`; keep
  idle ownership and serialize reset/init across reload, never infer an unmarked
  runtime owner.

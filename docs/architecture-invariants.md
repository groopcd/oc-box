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
  Give captured and preparation `podman exec -i` calls no stdin unless they
  supply input: they would take what the user types into the window.
- **`bootstrap.py`**: Baseline tools installed inside the container.
- **`sync_config.py`**: Container-only config refresh with dependency-cache
  reuse.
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
  (`history_reader._writable_by_others`). Accept it only on an item this user
  owns, for the account's own primary group, with this account listed and no
  other member or account in the group, names listed by local sources alone, and
  no access list. Anything unsure refuses; write for everyone always refuses.
  Checks on the private runtime and system configuration stay strict.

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
- **`workspace_service.py`**: Foreground V2 owner, same-user runtime-socket
  client leases, and host-loopback HTTP/WebSocket relay. Control credentials
  remain ephemeral memory only; no published container/LAN ports or shared host
  service. Owners wait for attached clients before sync/stop, and lifecycle
  locks remain exclusive against reset/purge/backup. Attach never refreshes
  credentials.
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
- **Workspace locks** are created 0600. Every opener tightens an older
  group-writable lock that is this user's own plain file, never through a link
  (`workspace_control.tighten_lock`).
- **Plain purge and a missing container:** never delete a private home volume
  that `sync` could still copy. With the container gone and the directory still
  this workspace's, refuse; do not recreate the container from inside purge.
  Only a record with no `ready` field and no recorded conversations never had a
  container; `ready: false` includes portable restores with a filled volume.
  Stale, taken-over and deleted projects are removable only with
  `--discard-unsynced` (or `--cleanup`), and purge then says no final sync ran.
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
  tab probes, or mount rechecks.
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
- **`podman_config_layers.py`**: Only the checked local Podman 6.2.0 disposal
  profile. Snapshot standard packaged/site/user configuration and drop-ins,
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
  opens. Validate mount/descriptor boundaries, bound each read and transfer, and
  open only verified private PNG, text or static HTML copies. Markdown is one of
  the text copies: never hand it to a Markdown viewer, or try to clean it for
  one, since viewers read it too differently. Avoid
  clipboard coupling, active HTML, arbitrary protocol dispatch, and mainline
  patches. Before each open, judge every container that is not stopped by its
  mount table as well as its configured sources, since a configured path does
  not prove what is mounted; refuse when either cannot be checked. Native PTY evidence is not physical Yakuake/Podman acceptance.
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
  under `_CHAT_REPLY_MAX` (512 KiB). Persisted Web Studio dashboard preferences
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
- **Local Studio pairing and Original OpenCode**: Redeem once under the verified
  owner lease. Default live Studio confirms the native pairing without mounting
  or serving Original OpenCode. Restricted Studio keeps the reviewed native
  view. For native releases returning a JSON pairing token, keep the
  native token server-side and issue a listener-local HttpOnly cookie. Keep the
  selected root, asset bounds, and owner checks in place for restricted Studio.
  Restricted Studio never forwards a selection change. The native view's model
  request before Send is answered locally, and only when it would change nothing
  (same provider and model, default variant).
- **`web_sessions.py` / `web_sessions.js` / `web_attachments.py` /
  `web_attachments.js`**: One first-party tabstrip around one unmodified native
  iframe, never private native-store seeding, asset patches, or nested wrappers.
  Preserve authenticated `/auth/` routing and native cookie/Origin checks.
  Explicit session selection wins; fresh reports supply ordered membership and
  exact selection. The web-only saved fallback attempts the pinned private
  native tab layout on canonical stable `2.x.y`, rechecks state, and
  verifies displayed IDs through the same private service. It never indicates
  focus, guesses a path/session, or substitutes history. OpenCode 2.6+ uses a
  file keyed by the exact private server URL; the normal owner keeps that
  loopback URL stable across launches. Never enumerate remote tab stores or
  create a native service registration to influence the storage key.
  Refusals retain the existing unavailable/index behavior and native Home
  option. Keep the exact automatic startup allowlist. On other
  stable V2 releases, attached clients may select an open root from a fresh
  report with tabs enabled from the exact owner TUI, verified through the same
  private service. That report does not replace the owner's saved binding.
  The separately qualified 2.6.7 and 2.7.0 attachment fallback can replace an ineligible
  published default with the first saved-tab root verified by the same service.
  It cannot replace native Home, supersede a usable live report, or update the
  owner's published binding.
  Keep history, recovery, sharing, and authentication guards independent. Public
  SDK and private layout compatibility are not established for all 2.x. Browser
  attachments remain explicitly enabled, trusted File-only, and manually sent.
  Admit only native releases with tested real-browser draft scoping and
  no-automatic-Send semantics; authenticated version or a DOM feature check
  alone is not proof. Recheck exact live URL, document, original target, and
  selection generation after asynchronous reads, including explicit away/back
  changes. Silent SPA excursions between public observations remain a documented
  residual race.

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

- **Installation folders, the host OpenCode program and files or folders a
  user's umask creates** (configuration, project marker, backup, export and TLS
  paths, package-manager environments) follow the history rule for group write
  (`host_file_open_policy.writable_by_others`); never add a bare `0o022` refusal
  for them. Files `oc-box` writes privately stay 0600. The installer masks group
  and other write itself.
- **`install.py` (under `src/oc_box/`)**: Copies the launcher to
  `~/.local/share/oc-box` and creates `~/.local/bin/oc-box`.
- **`installation.py`**: Staged immutable installed copies and launcher
  activation.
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

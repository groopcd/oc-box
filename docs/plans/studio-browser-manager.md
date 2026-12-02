# Make the published Studio manager functional

Base: published `devel` v1.9.628.dev0 (`f364eec5104baf91c283681bff13743ec645e14a`).
This is a work plan, not an activation or acceptance record.

## What we are finishing

Keep the published Studio, Dashboard, Chat Focus, and Workspace Manager
design. Keep the session rail, History/Archived navigation, inspector, and
one **unmodified native OpenCode** conversation and composer. The design is
not the work that remains. The [released web reference](../cli.md#web) and
[shell contract](../web-shell.md) describe the gap: Status and Sessions use
workspace metadata, Settings is page-local, and Terminals, Logs, Storage,
and Backup/Restore are guidance.

Develop the shared infrastructure and independent work in parallel. Keep
these activation/acceptance gates in order:

1. **All seven tabs work with one user-visible one-use launch link.** No new
   login credential, named account, custom composer, or LAN binding. Keep
   OpenCode's native pairing and cookie checks for native chat. A deliberate
   local grant controls management authority. A tab may require actual host
   review or an existing owner; it must initiate the real workflow, show its
   result, and give a specific reason if unavailable, not just list a CLI
   command. Normal one-link chat must still work without management.
2. **Add iframe-free chat backed by the same native OpenCode sessions.**
   This is Phase 3: a second chat view alongside the same set of workspace
   manager tabs, not a replacement for the Phase 1 native iframe. Both modes
   use a one-use launch link; neither requires a browser account. Do not
   claim live draft transfer between the two separate chat modes.

Phase 2 username/password sign-in is out of the combined release scope.
Keep named sign-in disabled and preserve dormant code and prior evidence;
do not integrate the Phase 2 feature branch or use it as an activation gate.

## Phase 1: one link, all tabs

### 1. Bind manager authority before adding new routes

- Implement an explicitly host-approved management profile for `oc-box web`,
  bound to the exact selected workspace, original launcher/listener, current
  private owner and its generation. Start with a foreground **owning** launch.
  Keep ordinary attach and chat unchanged. Enable manager attach to an existing
  owner only after validating a generation-bound exchange on its original
  counted connection; lost ownership is not permission to start, reattach,
  unlock, refresh credentials, or find a substitute.
- Native pairing authenticates the native app, **not** host operations.
  Issue separate, short-lived, revocable manager grants from the host-approved
  launch to the original browser. Bind grants to source, workspace, owner,
  capability, and browser lifetime. Start workspace-scoped/read-only; grant
  terminal input, mutations, host-wide reads, and cross-workspace targets
  separately. A typed confirmation or masked local prompt authorizes an
  operation; neither introduces another browser login.
- Treat the unmodified native iframe, rendered content, other local origins,
  and container output as unable to exercise host authority. The released
  iframe and shell share an origin; a different path, an `HttpOnly` cookie
  alone, or a message asserted by native content is not isolation. Prototype
  a separate private host-manager origin with the published design and a
  one-shot, audience-bound handoff from the **same launch link**, entirely
  within the existing Studio tab. Bind
  cookies/origins so an alternate port or the native origin cannot receive or
  use manager credentials. Verify native pairing and liveness through the
  original private service; never copy native credentials into manager
  storage or accept `postMessage` as native authentication. Prove navigation,
  draft handling and WebSockets still work in real browsers without weakening native
  `Host`/`Origin` checks or writing native browser storage. If safe handoff
  fails, keep privileged routes off; do not make a same-origin exception.
- Define closed request schemas and result/status categories for each domain,
  not a host-command runner, generic native API proxy, or arbitrary Podman,
  path, environment, session, or config parameter. Resolve opaque target IDs
  on the host. Require exact origin/authority, CSRF protection as applicable,
  bounded bodies, queues, deadlines and concurrency. Keep reusable
  credentials and terminal bytes out of status, URLs, logs, journals and
  diagnostic bundles. The one-use native code stays on its pairing path.
- Separate admission, worker/relay retirement, and native-work completion.
  Revoke new use on owner/selection loss, stop, grant expiry, and logout.
  Tie browser terminal clients to counted existing leases. Close and reap
  exact workers on detach, stop and page loss; do not claim a native job
  stopped because an HTTP/WebSocket client disconnected. Guard history sync
  and stop with the existing lifecycle rules and preserve uncertainty.

### 2. Implement each tab as an end-to-end slice

Build shared host-side services behind narrow typed methods. Reuse the
existing validators and backend policies; do not scrape the Textual screen or
make Textual a required import when running ordinary `oc-box web`.

| Tab | Functional behavior to deliver | Reuse and scope |
|---|---|---|
| **Status** | Live Refresh and optional follow for the selected workspace's owner/connection, inventory state, and available resource measurements, with sample age and distinct stale, unknown and unavailable states. A health indicator is not a start/stop control. | One scoped `status_report.collect_reports` registration with storage scanning off, plus private owner checks and a fixed-field projection. Do not serialize `DashboardBackend.collect()`; it can include host inventory and private paths. `HostSampler` is a separate host scope. Do not equate missing with zero, report an unobserved quota as fact, or infer readiness from browser attachment. Follow is explicit and non-overlapping; stop it when hidden/disconnected. No automatic starts, unlocks, sync or resource edits. |
| **Settings** | Apply display/refresh controls immediately, visibly distinguish their browser scope, and support reviewed save/revert for a finite set of eligible future-client workspace preferences. Show refusal without silently clearing a saved choice. | `tui_settings.py`, `workspace_preferences.py`, existing preference lock and validation. Browser-local values are not host policy. Save only known nonsecret settings; do not weaken read-only mode or change a running owner's settings. If exposing Host logging settings, take a separate host scope and explicit save via `log_config.save_host_settings`; never accept arbitrary config/env/provider keys or add live resource controls. |
| **Sessions** | Keep TUI tabs, workspace history, archived roots, children, search and selection correct; usable pagination and page-local favorites. With mutation grant, review and execute supported archive/unarchive and explicit tree deletion; re-read actual result. | `web_sessions.py`, `web_history.py`, `native_tabs.py`, `tui_sessions.SessionCatalog`. Pin store/source/project and selection generation. Don't confuse TUI membership, browser selection, and resume targets. Keep controller-archive provenance and typed, bounded full-tree review (including cross-directory descendants and native activity checks). No mirror sync or bulk deletion, no host catalog without its own scope, and no `FavoriteStore` path that writes during browsing. |
| **Terminals** | Pick an eligible native session, connect to its **persistent native terminal**, render output, send input, resize, detach, and reattach with native checkpoint/replay. Keep the approved docked drag grip and keyboard resize. An explicit **Open in new window** moves the terminal view without detaching; resizing that window fits the terminal, and closing or returning docks the same session. If the browser blocks it, the docked terminal stays usable. | `tui_backend.DashboardBackend.terminal`, `session_terminal.py`, `tui_terminal.py`, `workspace_service` leases and native authenticated WebSocket framing. Require independent permission before taking terminal control. Pop-out must retain the exact approved attempt and permit only one input surface, not a second controller or grant. No substitute shell, arbitrary command launch, or terminal recording. Bound buffers and keyboard/resize messages; strip container clipboard control and preserve native key behavior. |
| **Logs** | Actual current-workspace launcher activity and preparation-tail views, filter/severity, bounded follow/pause/reconnect and explicit copy of retained display data. Clearly mark loss, overflow or unavailable sources. | `activity_log.py`, `logs_cli.py`, `log_config.py`, safe projection and retention in `tui_logs.py`. Keep independent ring/journal formats and read-only access. Host/system sources and redacted external logs need explicit source grants and separate review; no raw argv/errors/authentication, clipboard data, transcript logging, or automatic fallback to broader sources. |
| **Storage** | Inspect live selected-workspace resources and known/unknown sizes; offer an explicit bounded usage measurement. Support explicitly granted host or all-workspace inventory as distinct scopes. On eligible targets, launch the existing reviewed single-workspace removal and report the outcome. | `tui_storage.py` inventory/action records, `status_report.py`, `tui_operations.py` and normal launcher locks. Browsing does not probe unrelated stores or mutate state. Host review and recheck exact identity/eligibility; keep existing project-file, history and recovery provenance semantics. Host OpenCode operations target session trees, not a whole database. No bulk wipe, engine prune, shared-cache pruning or CPU/RAM/storage edits. |
| **Backup/Restore** | Let the browser initiate, inspect, review, cancel and track supported session/workspace plans. Show archive kind (session `.ocsession`, full/portable `.ocbox`), approved destination summary and confirmed, partial, refused or uncertain outcome. Explicit host migration is distinct from workspace restore. | `backups.py`, `session_backups.py`, `host_backup_*`, `tui_operations.OperationController`, `tui_operation_io` and the existing private foreground workflow. Select/pin files and destinations on the host and use masked host prompts for archive secrets and trust phrases. No secret fields or arbitrary host paths in browser requests; no plaintext staging, overwrite, revived privileges, automatic rollback, unrestricted transfer, or false success. |

The unserved Sessions action worker handles archive/unarchive of one
exact row retained from the original counted workspace catalog. It requires a
local review of the unchanged source, selection and prior state, uses the
catalog's native quiet checks, and reads back the same native identity and its
actual archive state. A lost or mismatched result after admission is uncertain;
there is no retry, fallback, or selection/resume change. The native activity
checks do not eliminate races with other native clients.

**Phase 1 integration blocker (common source `14edc45`).** The paired Studio
foreground and `OriginalPairTransport` accept the legacy `GuestOwnerProof`.
The prepared launch instead holds a `HeldResidentOwner`, with no ordinary
`Owner.connection` or published controller. Its counted Gateway ingress now
verifies the original native peer, but does not bind that resident to the
paired manager document and its local review loop. The Settings receipt on
the paired foreground does not close this gap.

The approved Sessions read in `web_history.original_catalog` also requires the
legacy connection. It returns one bounded recent page of display rows, not a
retained native `SessionCatalog` or a selection lease. Its ID, title, child and
archive fields cannot reconstruct the native project, directory, parent and
revision that `SessionSelection` requires. A follow-up lookup from a browser
ID alone is not proof of what was displayed. The worker's separate
`SESSION_ARCHIVE` grant is currently bound to the legacy `ManagerScope` for
literal loopback origins; the resident scope available in `ManagerAccess`
is terminal-only. Neither a read grant nor a native iframe cookie, focus,
current tab, last-used session or Gateway connection can supply that grant.

The missing producer must retain the exact approved recent row and its
generation on the same original document, workspace and resident; retire it
when any binding becomes stale; and admit a separately authenticated proposal
for explicitly selected archive or unarchive. Bind a distinct mutation grant
and exact local review to that selection, then run the archive effect through
the counted resident adapter, limited to its metadata/activity checks and
the one reviewed archive-state PATCH. Return a separate expiring,
read-only result for that one proposal: only the worker's same-session readback
can confirm a change, and lost admission or verification must not retry or
report success. Until this handoff exists the Sessions pane remains read-only;
do not open another owner connection or expose a general native proxy for it.

`web_manager_resident_sessions.review_target` supplies the host-only target
observer for this handoff. Starting from an explicit foreground-selected ID,
it checks the detected project and the exact native row through the original
resident's counted, same-socket authenticated borrow. It rechecks the
unchanged row after local selection review and permanently refuses a retained
target on drift, expiry or revocation. This is target evidence only: it is
not wired to a browser document and does not approve or dispatch an archive.

The separate host-only `review_archive` consumes a retained target under a new
exact review of its revision and the single requested archive/unarchive
operation. The resident borrow checks two quiet-store pairs and the target's
inbox, compares the full reviewed revision again, and rechecks the owner and
stop intent under workspace admission before queuing the one native PATCH.
Completion requires an empty acknowledgement, same-socket readback of the
requested state with unchanged project and unrelated session metadata, and
verified borrow retirement. The effect returns only refused, completed or
uncertain. After uncertainty, no other archive action on that resident
Gateway is admitted. This is not a native compare-and-swap: native clients
outside the host admission lock can race the last check, including changes
that revert before readback. The foreground review must disclose that limit.
It is not a browser receipt or 2.4.1 live acceptance, and it does not offer
DELETE.

On the paired reviewed resident launch, Sessions now borrows the same
authenticated native peer for its approved recent catalog. The host retains
the exact native choices from that read until superseded or expired. After
the read worker retires, the original manager document may sign one visible
row and Archive/Unarchive proposal using a distinct subkey. The 204 is only
an acknowledgement; the original foreground still reviews the exact native
project, target, revision and operation. An explicit status check uses
separate authentication and returns only a fixed pending, refused, verified
or uncertain result. Ordinary read-only launches emit no proposal selector.
No native login is reissued; this does not change the pinned Chat selection.

On the paired reviewed resident, **Inspect tree** uses a separate signed
request for one exact row of the currently displayed Sessions page. The
original foreground controlling terminal must approve `INSPECT TREE` before
the GET-only observation; the prompt discloses the bounded private-store
inventory needed to rule out hidden descendants. The request keeps one
counted browser worker open. A replacement page, document/grant loss,
observed disconnect, or loss of the original owner cancels the observation.
Only after the exact native read borrow retires can the bounded in-scope tree
be shown on the host. The browser receives a signed fixed status, never tree
members or native diagnostics. Browser disconnect observation is not
instantaneous, and already displayed host output cannot be recalled.
Inspection is not a deletion preview or authorization and performs no
native write. It does not activate the installed Studio route.

The unserved tree-delete path requires its own grant and an independent local
typed confirmation of the workspace, selected ID and fresh review code. Review
shows every affected ID and parent in the bounded native tree (up to 50 entries). It
refuses any observed descendant outside the selected native project ID or
exact directory. It uses the original counted catalog, native activity and
terminal rechecks, and a final full-tree comparison. Success means a fresh,
complete native inventory on that same source showed all reviewed IDs absent,
all previously observed unrelated IDs still present, and no new/dangling
entries. Missing, invalid or ambiguous acknowledgment, authority or inventory
after admission is uncertain. An admitted delete cannot be replayed.
A recent page, even one reporting no earlier rows, does not prove a complete
cascade across native session locations and cannot authorize deletion.

The native recursive DELETE is not an atomic compare-and-delete. Another
native client can link a child after the last check; a child created and
deleted entirely in that window cannot be detected by inventory comparisons.
The path fails closed on observed drift or unsupported evidence; leave it
unserved rather than claim atomic scope confinement on this native contract.
This does not change Textual behavior.

The unserved Backup/Restore adapter builds local typed plans using the
desktop controller's workspace, archive-file and destination bindings. The
receipt carries only operation/status. Host-only options, native credentials
and key-file/recipient inputs are outside this adapter. Archive format
detection before unlock is a routing hint, not authentication.

On the paired prepared resident, the original manager document can offer
Backup/Restore and Storage proposals only after a separate controlling-TTY
opt-in. A read grant alone is not enough. Requests are signed and carry only
an opcode and one-use challenge values. A proposal acknowledgement is not a
result. The page checks a separate signed status; it never infers completion
from a disconnect. The host chooses all paths and approves the exact review
on its controlling terminal. An approved writer handoff ends the ordinary
Studio connection and starts the original owner's finalization. The writer
still requires the exact original finalized scope and verified stop; a
proposal, disconnect or handoff acknowledgement does not authorize a retry.

The pinned child retains the normal masked password prompts. Read-only
inspection checks the authenticated source, may run with the original
resident held, and prints its bounded summary only on the host terminal.
The existing backup executor acquires normal exclusivity and requires the same
container ID and run to be positively stopped under that lock; it cannot stop
the source or bypass the durable managed-guest fence. Restore authenticates
that same reviewed source, asks the host to review the decrypted metadata,
and verifies the independently selected fresh workspace is created and
stopped before completing its registration. Combined host/workspace archives
are refused. A fixed acknowledgment plus the matching child exit is required;
a missing result does not count as success.

After the original drain, native reap, stop and release are all verified,
the archive continuation now detaches one fixed result from the actual
once-only writer outcome. The accepted signed proposal, exact operation and
original launch scope bind its in-process audience before drain. The result
holds only that audience, a deadline, and a completed, refused or uncertain
state; it holds no owner, grant, review plan, path, secret or executor. Only
the same audience object can take the result, once, within five minutes of
the approved handoff. Unverified finalization, expiry or loss produces no
deliverable result and does not authorize another writer.

For an original paired writer proposal, a distinct private loopback
WebSocket can accept one connection before approval. Its exact sibling
origin is advertised only in the manager document and its `connect-src`;
the native frame policy is unchanged. The receiver rejects cookies and
requires the exact manager Origin. The original document proves its
proposal-specific key against a fresh challenge on that socket. The
receiver accepts no subsequent application input and is separate from both
original listener roles and their drain accounting. The host requires proof
from the original proposal's receiver before presenting a writer review and
rechecks and seals the same peer before committing the handoff. Missing or
observably lost proof before commitment refuses the proposal without a writer
or handoff; read-only archive inspection remains available. A seal followed by
a refusal retires that receiver. The original manager validates one signed
fixed reply in the same document. Disconnect observation is bounded by the
socket check: a loss after the last check can prevent delivery, but does not
cancel a committed writer. In that case the result is unavailable in the tab,
with no reconnect or retry; the host terminal still reports the actual
outcome. This path requires integrated browser and host acceptance on the
frozen candidate.

The result receiver reports its own local retirement through `finish()` and
`close()`. Verified retirement requires the exact listener's closure, exact
closure of any accepted peer (or positive evidence that none was accepted),
and completion and joined exit of the original receiver worker if started.
Descriptor substitution, uncertain closure or a join timeout leaves that
verdict unconfirmed, even if later cleanup observations succeed. Receiver
retirement does not establish browser delivery, change the verified writer
or shutdown result, or participate in the original owner's drain verdict.

For a session backup, **Select for backup** in Sessions binds the exact row
from the current signed catalog. The host approves a metadata read, then
reviews the complete ordered tree and a new `.ocsession` destination before
typing `APPROVE SESSION BACKUP`. The existing tree inspection eligibility
applies, including quiet sessions in the original project and exclusion of
the current Chat session. The proposal requires its own proved result
receiver before the host review.

After browser drain and the required checked history transfer, a separate
bounded check compares the approved tree against the original retained
read-only SQLite connection and the checked exports. A framed mismatch on
the verified unchanged source declines the backup while allowing ordinary
finalization. An uncertain reply or source change leaves the owner retained.
Only verified release allows the writer to prompt on the host and publish
the encrypted archive to the reviewed new name. The writer confirms the
named ciphertext bytes before reporting success.

Changing panels or refreshing the Sessions view retires the old selection's
proposal and status controls. A receiver that already sent its one proof can
still report the matching fixed result in the original document. A page unload
or disconnect can prevent delivery; a committed writer is not retried.

Present-workspace removal is blocked before dispatch. The host review shows
the original workspace, container identity and registered home volume; it
does not construct an ordinary purge plan or solicit a destructive phrase
while effects are unavailable. A missing managed-guest slot is not proof of
finalization; a stored retirement receipt still leaves the ordinary writer
fenced. Browser drain or a successful stop alone cannot prove that history
was archived.

The [strict uninstall model](../uninstall-workspace-preflight.md) does not
supply a production single-workspace executor: its model reviews the full
registry scope and its pinned Podman reader does not certify a populated
store or expose a remove transport. Before enabling Storage removal, consume
the original in-process finalized-scope outcome, verify retained history and
host archive provenance, and obtain an independent typed controlling-terminal
approval for the exact workspace/container/volume. The executor must retain
exclusive custody through no-force removal and exact absence verification
(including exclusion of volume-name replacements). Retain project files and
host archives; never remove uncertain fences, restart for sync, fall back to
purge, or broaden the target scope. The paired page can report the refusal;
it has no result channel surviving browser drain, and this is not live host
acceptance.

An exact, uniform, non-global session backup can publish a no-overwrite
host-private receipt outside its archived registry. It binds the verified
ciphertext, original workspace and project, and checked tree, distinguishing
SQL `NULL` from empty text. Restore preparation requires that receipt before
unlock and checks the archive and receipt again afterward. It prepares fresh
unprivileged IDs only for the paired owner's exact registered project root.
Other scopes remain unavailable. Studio restore preparation also refuses
user files and tool file outputs until native blob-table effects can be
verified; ordinary session archive handling is separate.

The prepared requests still do not authorize a restore. The original owner
must admit one local review, verify browser drain, and consume the exact
requests on its existing prepared carrier before `SETTLE`. Check fresh-ID
absence and grant each import under renewed stop and custody checks. Preserve
the preexisting history and independently verify the approved native delta
before taking the final checked snapshot. Request that snapshot once on
the original pipes, bound to the exact restore batch. The guest must read
on the same accepted connection, and the host must match the fresh
contents against its original review. Check that the bounded snapshot has
room for the approved changes before the first grant. The guest must finish
its final source check before confirming delivery of the snapshot. An ordinary
`SETTLE` or a guest import report cannot substitute for that exchange. A lost
or partial result keeps attempted and verified IDs distinct and retains the
original owner; no automatic retry, compensating deletion, or ordinary launch
follows.
Session inspection also needs the archive engine's reviewed file pin and
authenticated source verification before browser dispatch can be enabled.

Build in this order:

1. **Read side** — Status, display Settings, Sessions, Logs follow, and Storage
   inventory. Use descriptor-safe, metadata-only snapshots with stale-generation
   rejection after a selection change. Merely navigating a tab does not start
   monitoring, read private history, take a lease, or run an operation.
2. **Interactive terminal** — the existing native client lease with bounded
   bytes, visible attachment/release, and tested cancellation from idle and
   backpressured states. Certify owning mode before enabling attach-only mode.
3. **Reviewed operations** — Settings saves, session mutation, storage review
   and backup/restore. Use a one-operation review record bound to the original
   authority, selected target identity, approved scope, deadline, and expected
   state. Revalidate at the host worker before effects; reject stale, duplicate
   or previously consumed confirmation. Expose bounded progress and verified
   results without leaking prompts, paths outside scope, or process output.
   Cancellation never automatically retries, force-stops, or undoes a mutation
   whose result is not confirmed. Retain the existing host-only secret reader.
   Operations that need exclusive workspace access cannot run inside a
   browser worker holding the conflicting lease. After host approval, fence
   admission, verify drain, acquire normal exclusivity, and recheck the plan.
   Give the browser a separately scoped, read-only receipt for that one
   operation so it can observe completion even after the workspace listener
   closes. Do not re-open an owner, widen authority, or claim success if
   the worker or receipt is lost.
4. **Connect the final UI** — keep labels, responsive panes, keyboard/focus
   behavior and native drafts. Replace permanent guidance with live controls
   and truthful empty/denied/expired states. Every required operation must
   finish as an observable browser flow, even if a separate host review or
   confirmation is part of it.

### 3. Phase 1 acceptance

Use the [paired browser operator handoff](studio-manager-browser-acceptance.md)
to record both chat transitions and all seven tabs on the reviewed fixture.
The handoff keeps unavailable functionality and unverified effects incomplete.

- **Unit/contract:** grant/Origin/session replay, cross-workspace and
  cross-store rejection, rejected untrusted paths and payloads, bounded
  streaming, stale review/refusal, read-only fences, fixed diagnostics,
  concurrency, capture/redaction, and operation acknowledgements.
- **Installed browser:** package the actual shell and native app; verify
  normal navigation in Brave and Firefox separately. Start with one URL,
  no automatic new tabs or windows, no profiles, logins or JS patches to
  native. Demonstrate every tab including an actual terminal viewport,
  docked drag and keyboard resize, explicit pop-out/window resize/return,
  detach/reconnect, log follow, and a disposable backup/restore.
  Also verify selection, drafts, one-use link replay, native cookie authority,
  manager grant isolation, browser exit/reload and expiry. A mock transport or
  screenshot is not an end-to-end pass.
- **Rootless host:** on a disposable external host, verify use against the
  original private owner in supported owning and attach-only profiles,
  concurrent native TUI/web/terminal use, explicit
  revoke/stop, bounded idle and backpressured close, genuine lease exit,
  history preservation and verified complete/partial operation outcomes.
  Record exact source, native and packaged identities and clean up fixture
  resources. Preserve the existing review gates in [testing.md](../testing.md).
  Local Podman substitutions, older TUI observations, prior OGD pipe receipts
  and earlier releases do not validate this new browser integration.
- Only declare Phase 1 complete when all seven tab flows work on the same
  supported installed profile and host acceptance is reviewed. Preserve
  quiet startup, `logs --tail -f`, native OpenCode unmodified, ordinary
  foreground/attach semantics, and old installer channels. Update the shell
  contract and testing strategy; update `docs/cli.md` and regenerate manuals
  when CLI behavior changes.

### Development checkpoint

The feature branch has page-local live membership follow and Favorites in the
published layout. The real loopback Chromium smoke exercised one native link,
its replay refusal, Status follow, Favorites, and retention of the native
iframe/draft with OpenCode 2.4.1. Host lifecycle and exec are still substituted.
The host-approved read dispatcher, closed Status/Logs/Storage projections,
and locally reviewed operation receipts are tested internal seams; they are
not browser routes or finished tabs.

The existing-only terminal helper reused the current native PTY in a
non-root loopback fixture on native 2.4.1: no PTY when absent, normal client
created and attached one, and existing-only input and detach used that
same PTY without fallback creation. A bare create had not yet selected a
current PTY and was correctly refused. This proves the tested helper
contract, not browser wiring, owner-observed release or host acceptance.

An architecture probe used a synthetic manager document at a distinct
loopback host with the prior demo's ordinary launcher and unmodified native
2.4.1. Chromium 159 accepted a directly opened native pairing link (302,
then 200 for Studio), refused cross-site iframe navigation with its Local
Network Access check before native HTTP, and returned 401 for Studio after
the detached cross-site top-level attempt, including a reload. This rules
out those simple handoffs on the tested profile, not every separate-origin
design. The native-first alternative kept the paired native tab and fixture
iframe intact while opening an isolated loopback manager. Real Chromium
exercised the actual Status, Logs and Storage read panels there, including
explicit measurement, literal log filtering, and denied foreign-origin and
revoked reads. That companion used a fixture grant and synthetic data; the
next gate is a real host-reviewed handoff and live owner-scope collector.
Do not disable browser protections, weaken native authentication, or put host
routes on the native origin.

Use normal navigation in the user's existing Studio tab. Do not open a
second tab or window for launch, pairing, chat or the manager, create a
browser profile (temporary or permanent), inspect or change the existing
profile, attach browser debugging, or require private mode. The only
window exception is the user's explicit terminal pop-out, with no second
pairing, host grant, native controller, or chat view. Do not move or reload
a mounted native iframe to enable or
return from host controls. The launcher-controlled profile and detached
manager experiments are historical evidence, not deployment designs.
Existing-browser controls require a separately reviewed authorization and
origin boundary; native pairing alone still grants no host authority.

The unserved one-use join requires an exact local review and continued
verification of both the native pairing and its isolated companion.
Observing a closed side or lost link fences further reads, including after
the join is redeemed. The reviewed-operation controls exercised actual
receipt states in Chromium: success only after fixture host approval and
verification, confirmed pre-dispatch cancellation, and a fence after an
uncertain outcome. The manager listener, real pairing association, live host action
workers and installed profile remain separate acceptance work.

The unserved Settings worker saves only five existing future-client booleans
for the approved workspace. The ordinary preference lock serializes the
exact reviewed snapshot comparison and publication. The worker rechecks
grant and target, reads back the result, and fences dispatch on uncertainty.
This tests actual synthetic files, not a browser write or a live authority
producer. It is not a resource-control interface or a live client toggle.

The isolated terminal panel passed a real Chromium fixture for explicit
attachment request, host-controlled visibility, keyboard input, resize, and
confirmed versus unconfirmed local retirement. Its renderer and transport
were synthetic; it does not verify native controller readiness or release.
No browser terminal was mounted in the published layout.

The unserved terminal panel now mounts the actual display-only viewport.
Its transport contract accepts only decoded, bounded `ManagerTerminalView`
snapshots (text cells and cursor, no VT or scrollback) from the exact
host-authorized attempt. Node fixtures exercised literal rendering, replay
and geometry refusals, clearing on scope loss, and separate local retirement
receipts. The host projection also passed tests with the existing optional
pyte emulator; output never sends replies to the shell. A resize clears the
old screen and disables input until the ordered host acknowledgment and a
fresh projected frame at the matching resize revision arrive. Neither that
acknowledgment nor a local cleanup receipt proves native controller readiness
or release.

The unserved host frame publisher owns one terminal/view pair on a single
worker thread. It spends an exact target-and-grant approval once, validates
the current target and `ManagerAccess` lookup, and serializes only bounded
typed snapshots. Ordered resize acknowledgments precede new-geometry frames.
Every synchronous delivery has a deadline and authority rechecks around
backpressure; a failed handoff fences the attempt without queueing or replay.
The worker's separate retirement status does not depend on transport success.
Synthetic PTY/pipe and pyte fixtures test those boundaries. A revocation can
still race the final check and an actual write; bytes already delivered
cannot be recalled.

The unserved terminal command adapter binds that exact worker before entry
to one host-observed stream and original manager document. Its closed binary
records carry only input bytes, resize dimensions, or detach, with consecutive
command serials and checked viewport revisions. The worker rechecks that
binding as well as the original grant and target. Input is a single bounded
nonblocking PTY write: an accepted write is not native consumption, and a
failed or partial write is uncertain. No adapter or manager PTY input queue
retains a suffix. Input and resize use the same ordered publisher; detach
returns a separate typed local cleanup receipt, including uncertainty. No
record can attach, restart, or replay. Synthetic sockets and pipes exercise
these contracts, not authorized browser delivery or a native controller.

The unserved terminal stream pump borrows one exact already-admitted
`AcceptedWorkers` socket on its owning thread. It checks the fixed command
header before reading one bounded body, then writes only typed local-client,
viewport, acknowledgment and retirement records. Reads and writes have
deadlines and recheck the original document, worker and lease around I/O.
An abandoned partial record is neither replayed nor followed by a receipt.
The socket is spent on exit and the registry still owns its closure. A sent
retirement record means local socket handoff only. The registry requires
independent evidence of the original lease's release before it discharges
the terminal activity; local cleanup alone leaves the drain unconfirmed.
The small socketpair fixture exercises ordered delivery, revocation and
partial or uncertain outcomes.

The production terminal route and panel remain disabled. The resident
selection adapter consumes an exact document-signed session proposal on an
original counted manager worker. It uses one resident OGD connection, whose
original native accepted socket and authenticated `/api/info` PID are checked
before the fixed `GET /api/session/{id}`,
`GET /api/experimental/session/{id}/terminal`, and
`GET /api/experimental/session/{id}/terminal/read` requests. The session
must belong to the pinned workspace directory and the `ptyID` from `/read`
must identify a unique running terminal. The result is a read-only
observation, not a browser terminal grant or a PTY reservation. A confirmed
metadata-tunnel retirement proves only the closure of that read activity.

The admitted 2.4.1 terminal contract uses
`GET /api/experimental/persistent-pty/{id}/snapshot` for `info.output.tail`
and `checkpoint`, then a WebSocket on `/connect` with `role=controller`,
`takeover=false`, `input_protocol=1` and one `attachment_id`. The checked
stream reports `attached`, `controller_changed`, `replay_complete`, `resized`,
and `exited`; it does not supply a verified independent, post-close
retirement receipt for that exact attachment. In particular `/read` reports
the current PTY, not the current controller, and a WebSocket close, a
different controller, PTY disappearance, or a local client reap does not
establish that the original remote exec cannot attach again and its
original native attachment has retired. No other release route is admitted
by the verified profile. Without that independent observation, do not
advertise or activate terminal control. The popup receives no stream or
credential. Stock-browser and external-host verification of the same
native PTY and owner-observed retirement remain gates.

The stock 2.4.2 transport audit found the same limitation: the WebSocket
finalizer closes the daemon socket, and the daemon's queued detach has no
attachment-specific reply. `controller_changed` can denote demotion while
the old subscription is still present. A supported release path needs an
authenticated, recoverable acknowledgment tied to the exact daemon
incarnation, session, PTY, and non-reusable lease, after native removal
and rejection of late use of that lease. It must leave the shell and its
checkpoint intact. A deliberate shell exit is not a substitute.

The unserved terminal handoff reference moves one inert viewport between
dedicated dock and child document slots. The original manager retains the
one approved attempt and transport. A verified dock click creates one short
preparation; a blocked or expired popup leaves that dock usable. Only a
fresh, same-origin proof for the exact prepared document can move the view.
The old input lease is discarded before the move, and a return or verified
retirement of the old surface gives the dock a fresh lease without reattaching.
An unsettled input or resize stays with the original attempt and is never replayed. A
window-fit observation coalesces one intent and measures fresh cell geometry;
resize still requires the worker's ordered acknowledgment and a matching new
frame. Returning retains the worker's last acknowledged geometry until an
ordinary dock resize. The Node model exercises actual viewport adoption with
synthetic documents, not a browser popup or a no-longer-current document.

The reference does not implement `window.open`, a child bootstrap, or any
authority producer. A deployment needs reviewed child-document and surface
retirement evidence, including same-origin navigation behind the same
`WindowProxy`, blocked/discarded opens, and loss of the original manager.
An origin, opener, window handle, or `pagehide` alone is not that evidence.
The adapter must dispose only the exact empty child on return or refusal
and not reopen automatically after a block or ambiguous outcome.
Do not grant the child a request credential or service client, navigate it to
the manager application, or leave the old panel's input/resize path active
alongside the handoff. Same origin does not isolate a child from untrusted
same-origin script. In ordinary Brave and Firefox, verify transient activation,
popup policy, DOM adoption and focus/IME, measurement and resize bursts,
return/close and no duplicate controller. Then verify on the external host
that these transitions retain the original native PTY and lease, with
no second native client, attach, or pairing. Until those gates no live
terminal popup is enabled; launch, pairing, chat and manager do not open a
second window.

The unserved browser adapter has a Chromium 157.0.8103.78 lab
pass for the **controlled** move and **Return to dock and close window**
path. It only opens a fresh initial `about:blank` from the exact trusted
manager control with transient activation. The child inherits the effective
origin; the parent pins the actual `Document`, root, body and private slot,
severs the opener, and installs only inert DOM and its own listeners. It
does not navigate to the manager app, transfer credentials, or create a
service client. The fixture used real trusted automation clicks, keyboard
focus and Chromium window bounds, with the original arbiter and literal
viewport and a synthetic worker sink. It checked the one viewport and
transport through resize/return, bounds measured from CSS geometry, input
blocked until the matching projection, and a real CSP-sandbox popup refusal
leaving the dock operational.

The negative closure evidence remains: ordinary same-origin navigation
replaced the document behind the same proxy; a same-origin navigation with a
different COOP group kept a live replacement while `WindowProxy.closed`
became true, as it did on actual browser-managed close. `pagehide` is an
invalidation hint, not a reason code for close. The initial adapter fenced
these losses. The follow-up redocks on a narrower positive: it revokes the
old input/resize lease, aborts the captured child's listeners, verifies the
exact inert mount in its retained original document and slot, then removes
and adopts it into the freshly verified dock. It never asserts physical
closure, closes a replacement, or retries a popup or worker operation.
An in-flight resize still needs its acknowledged revision and matching
frame before new dock input can resume.

The Chromium fixture distinguishes actual browser-managed close from both
ordinary replacement and COOP navigation. All three redock the same held
viewport and preserve the original resize attempt; replacements stay open
without terminal authority. The fixture checks that the original slot is
empty and its input listeners are removed. A displaced slot or lost manager
proof still clears and fences. The explicit return button still moves the
view while its document is current, then closes only that exact child.

The actual unserved terminal panel now composes this adapter rather than
running its own dispatcher beside it. The panel owns the host-review and
local-retirement UI; one arbiter owns both focused input surfaces, the dock
drag/arrow/exact-size controls, popup fit, and the frame/revision sequence.
Each resize carries the currently projected revision and waits for the
matching acknowledged projection. The integrated Chromium fixture uses
trusted dock drag, arrow, and exact-size gestures before pop-out and
continues that same sequence after return. It also checks detach while the
popup is active: the view is disposed immediately, and an unconfirmed
receipt does not green-light reuse. Reconnect still needs a fresh explicit
host-reviewed attachment. Moving, returning, or closing the child through
the browser never issues another attachment.

These are isolated-profile lab results with a synthetic transport, not live
integration or owner-observed retirement. Brave/Firefox, real keyboard/IME,
authenticated framing and production owner/lease proof, and disposable
external-host verification of the same native PTY and lease remain gates.
The fixture opens no manager or native routes:

```sh
PYTHONPATH=src python3 -B tests/smoke_web_manager_terminal_window.py \
  --chromium /path/to/real/chrome
```

The same integrated panel and synthetic worker also passed four cases on the
digest-pinned Playwright Firefox 159.0 artifact (revision 1572, Playwright
1.65.2). The lab exercised trusted dock drag, arrow and exact sizing, a
trusted popup with independent real layout and window resize, Return while
its projection was pending, and browser-managed close followed by redock.
Both returns kept the exact viewport and the same revision stream. Synthetic
detach cleared the surface but preserved the unconfirmed retirement warning
and did not allow a retry. The tests did not modify the renderer or arbiter.

The artifact's bundled AutoConfig disables its popup blocker and differs
from ordinary Firefox in cookie and process isolation defaults. No preference
argument, browser setting edit, or user profile was supplied. The panel still
refused synthetic clicks. The CSP-sandbox case threw from `window.open`
instead of returning Chromium's `null`; Firefox showed the conservative
unverified-window notice and kept the original dock usable. This is not
stock Firefox or Brave acceptance, general popup-policy validation, or live
native PTY/host acceptance. Run in a disposable network namespace with only
loopback up and the driver pre-cached:

```sh
PYTHONPATH=src uv run --offline --no-project --with playwright==1.65.2 python -B \
  tests/smoke_web_manager_terminal_firefox.py --firefox /path/to/retained/firefox
```

Ordinary paired, independently paired, and unpaired clients presented
indistinguishable metadata to the separate manager origin: none carried
evidence of the original native cookie to that origin. The exact negative
loopback test keeps the original native link and iframe unchanged.

A separate first-document fixture passed in Chromium with a launcher-controlled
disposable profile and a fixture-specific manager credential independently
provisioned over its private automation pipe. One native pairing opened the
companion before the native iframe mounted; wrong origin, replay, and a
copied ticket without the manager credential refused. The original tab then
mounted the unmodified iframe. A pre-existing same-origin service worker
could intercept the original redirect before the intended document; that
case did not issue a ticket. No page-supplied freshness claim should stand
in for control of the profile. This is a feasibility pass for the fresh
profile only, not a production proof producer or permission to replace a
user's browser profile. Ordinary native-only manual pairing stays unchanged.

A same-tab transport probe used fresh sibling names under a random
`.localhost` suffix. Stock cookie and frame policy in lab Chromium let a
synthetic native pairing redirect the original tab to a separate manager
origin. The native iframe still received its synthetic host-only
`SameSite=Strict` cookie, the manager did not receive it, and native
frame JavaScript could not read the top-level DOM. Toggling the fixture
manager left the frame mounted and did not open a second tab. That first
probe did not use a native app or native pairing.

The follow-up `tests/smoke_web_manager_same_tab_native.py` passed in lab
Chromium 157.0.8103.78 against stock OpenCode 2.4.1 (SHA-256
`ec93043f18f8a6b4d8e71ec9260e292ba6f91b66b142782135d40f0b58b0c152`).
It used a fresh, provider-denied native service on literal loopback with
a synthetic project and random `native.<label>.localhost` hostname. After
stock pairing redirected to `/`, the fixture explicitly navigated the same
tab to its inert `manager.<label>.localhost` document. The actual native
session frame authenticated and retained a typed, unsent draft and the same
document across panel toggles. The two origins could not read one another's
DOM. The transcript, inbox and activity did not change.

The manager hostname received no native cookie; a separate listener at
another port on the **native hostname** did. A port in the cookie name is
not a browser delivery boundary. For native `/api/info`, the cookie worked
with missing or matching Origin but not the manager Origin. Synthetic
controller Basic auth worked in all three cases and must stay completely
outside the browser. The unchanged legacy Gateway passed `/api/info`
through the sibling alias but refused that alias for first-party assets.
Its exact listener/origin checks were not changed.

This proves native frame and draft feasibility in the fixture, not a
production handoff or grant. A redirect by itself grants nothing. Still
required: verified original listener/origin ownership, protection against
interception before the trusted document, and independent host approval for
a one-use, revocable grant to the exact companion. Do not copy native
credentials, weaken Gateway checks or place host routes on the native
hostname. WebSockets, Brave and Firefox under their normal policies, the
installed launcher, and external-host lifecycle remain separate gates.

An isolated parent cannot reuse the published shell's same-origin iframe
URL inspection to follow native selection. Verify selection against the
original private owner rather than treating a frame message as native
identity or operation authority. If exact selection cannot be observed,
show it as unavailable instead of navigating or remounting chat to infer
it. Opening or closing management panels must not replace the mounted
frame, change its `src`, or depend on the browser preserving a draft
across a top-level navigation.

## Phase 2: historical named sign-in plan (not proceeding)

This records the earlier design, not an instruction to continue or activate
sign-in. It kept the browser account vault separate from
the provider vault, even if both use the same host vault UI or encryption
helpers. Provider entries (including values named username or password) are
never accounts. A browser cannot read provider values, unlock the host vault,
or submit an archive passphrase. Store reviewed account registration records
or verifiers, not retrievable plaintext passwords.

1. **Account lifecycle on the host.** Use the existing encrypted account store
   (`web_accounts.py`), host `secret_prompt` flow and reviewed enrollment/CAS
   work. Define explicit initialization, enrollment, account reset/revocation
   and recovery, preserving private store mode, byte/path/generation identity,
   locks, explicit host approval and independent host-backup consent. No
   automatic account import or activation from workspace archives.
2. **Trusted browser sign-in.** Resume the existing named-HTTPS design with
   local account/workspace origins, audited certificates and exact approved
   authentication artifacts. Select and review a supported PAKE profile and
   matched browser/verifier artifacts, including reproducibility, dependency
   advisories, licenses, and applicable IPR, before distributing anything.
   Preserve the old dependency and enrollment refusals until validated.
   No plaintext HTTP, Basic-auth shortcut, or silent fallback to a weaker
   password scheme. Bound login attempts and use non-enumerating failures.
3. **Complete owner and writer fences before activation.** Finish the
   named-owner stop/retirement fence and a compatible registration/admission
   boundary that older supported launchers either understand or refuse before
   any write. Read-only registry checks are not ownership. Cover every
   supported writer, including backup, restore, reset, purge and sync, without
   converting or silently starting an existing legacy workspace.
4. **Bind account to the same manager.** Use short, origin-bound handoff and
   separate revocable grants, not an account password forwarded to OpenCode.
   Bind each account session to the exact owner generation and authorized
   workspace/role. Exercise logout/revoke/expiry, copied-cookie replay,
   account store replacement, host stop and browser interruption. Keep native
   credentials and provider vault unlock independent. Decide whether the
   one-use path remains as a documented alternative; do not change its
   behavior by adding the account store.
5. **Release gate.** Exercise real encrypted enrollment, correct/wrong
   password, rate limits, restart/revocation, native iframe and all seven
   manager tabs in supported browsers on the exact packaged host candidate.
   Require clean teardown, no pending store commit, no unintended cross-role
   or cross-workspace access, and exact artifact/CI/security review. The
   earlier named fixtures and visual work are input, not installed acceptance.

## Reuse order and branch discipline

- **Start from the shipped base.** `web_sessions.py`/`.js`/`.css`,
  existing native `Gateway`, `web_history`, and the tested layout already
  implement the visual and native browsing portion. The host TUI already
  contains the narrow operation sources listed above. Extract shared,
  stdlib-compatible boundaries before building equivalent logic twice.
- **Reuse private owner/relay work without enabling it wholesale.**
  [The managed Gateway plan](web-studio-managed-gateway.md) describes the
  already merged `0998533` and `18eaf30` family. Audit its accepted-worker
  accounting, cookie/owner rechecks and exact OGD v3 drain as potential
  transport building blocks. Reuse the bounded generation/attach contracts
  from [the integration gates](studio-integration-gates.md), not raw native
  forwarding shortcuts, dormant guest activation without review, or historical
  success labels. `studio_registry.py` is
  a read-only identity aid, not new registration/write authority.
- **Keep named activation out of scope.** The dormant encrypted-account,
  TLS and enrollment foundations already present in the published baseline
  are not part of this rollout. Do not use them to grant manager authority.
- **Bring forward only a missing, reviewed component and its tests.** Before
  each cherry-pick or merge, compare paths and patch-equivalence against
  `devel`, verify the exact contract, and rerun the affected tests at the
  new source pin. Do not import older workflow, channel/version, host-store
  mutation, authentication, UI or lifecycle decisions simply because they
  share a development branch. Keep each milestone reviewable, and merge
  completed work only after its scope and evidence are clear.
- **Release the combined result, not a lab milestone.** Integrate only
  verified Phase 1 and 3 components against the current development and
  stable sources. Verify both chat modes with the same workspace manager,
  the one-link flow, original-owner history and drain, real installed
  browser behavior, and reviewed external-host acceptance. Freeze and
  independently verify exact channel sources and artifacts before separate
  development and stable publication. Do not skip a failed gate or
  publish a branch still exposing guidance in place of required flows.

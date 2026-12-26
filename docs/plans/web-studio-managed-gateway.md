# Private managed Gateway: original owner and opt-in Studio routes

> **Removed:** the installed Studio path was deleted. This page is kept as a
> design record; some of the files and commands it names are gone. The Gateway
> is gone. The durable guest fence and its launcher refusals, from
> [Unserved durable guest lifetime record](#unserved-durable-guest-lifetime-record)
> through [Workspace backup source custody](#workspace-backup-source-custody),
> still ship.

`web_studio_guest_gateway._ManagedGateway` is an explicit internal composition.
It is **not** called by `oc-box web`, the owning launcher, `stop`, or
`Owner.shutdown`. There is no installed flag, config, first-party route,
fallback, or release. Legacy Gateway, including its one-use pairing and
Studio wrapper, is unchanged. Raw native transport remains the default for
this internal class.
Forwarded authentication, Host/Origin checks and native cookies belong to
unmodified OpenCode. It reads a bounded initial head before starting native
transport; beyond the head/final response handling this is a byte relay, not
HTTP request framing, pipelining, or a half-close bridge.

## Binding and ingress

- Construct `_ManagedGateway(proof, port=0)` in the foreground with the exact
  original `GuestOwnerProof` and lifecycle lock, then call `start()` once. It
  creates the real Gateway and reserves one canonical IPv4 loopback socket.
  The one-shot owner handoff pins the same original proof, native identity and
  reserved socket **before** `listen()`. The reservation cannot be started
  through the legacy acceptor. The actual listening proof is checked before
  dispatch; a copied URL, foreign listener, named/attach connection, or second
  reservation cannot replace this scope.
- `binding` returns the exact `_ManagedBinding` while this private path is
  active. Its `owner`, `identity`, `native` and `current()` have the same shape
  as the original `_UnservedBinding`. `current()` returns only the original
  `GuestBinding` object, after checking the listener, owner run and stop
  baseline. The managed binding is also pinned to the original listener's
  recorded binding object and `AcceptedWorkers` registry; a copy or foreign
  registry cannot start a managed exec. `bind_unserved()` remains probe-only.
  This is the intended review seam for later page-scope work, not permission
  to use another registry, native connector or guest route.
- The controlled acceptor revalidates the original listener before and after
  `accept`. It owns any pending result until a proven close or transfer into
  `AcceptedWorkers`. Registration and the capacity charge precede header I/O
  and dispatch, including for silent or malformed peers. Each complete head
  can admit at most one `GuestDuplexExec` before spawning the fixed providerless
  worker over original workspace admission. It pumps OGD v3 with the native
  response-header filter and opaque duplex upgrade bytes. No legacy proxy,
  host native dial, route helper, or credential injection is used.
- The acceptor checks the same owner periodically even without traffic;
  startup and native spawn recheck the original scope. An observed loss
  fences ingress and wakes workers. This is not a continuous attestation or
  atomic with external changes between observations. There is no external
  `stop` coordination or release authority.

## Drain is evidence, not cleanup permission

Call `drain(join_timeout=...)` on the same foreground thread. It fences new
dispatch, wakes exact accepted browser sockets and admitted execs, and joins
the original acceptor and all worker threads with one shared join budget.
The acceptor closes only its original listener with an exact close check;
every accepted socket must have been closed or transferred and accounted for.
Every attempted exec must retire via its original OGD v3 `CLOSED` challenge,
strict stdout EOF and exact clean wait status. Workers which never start
native work require no native receipt. An unexpected acceptor exit, uncertain
dispatch/launch/retirement, missing receipt, or substituted descriptor cannot
be converted to success. The coordinator retains exact unresolved handles,
does not call `abandon()`, and never forces local or native termination.

Only after transport retirement, separately re-observe the exact original
owning lease with its existing bounded inspect. This includes the foreground
lock object, original service child and immutable running container
generation. The inspect is additional to the thread join budget. A lost
lease is not positive drain, even when all local sockets and threads ended.
No guest admission registry is opened in this raw-only profile.

## Private Studio fixture profile

The internal `studio=True` constructor adds a first-party document and fixed
assets and API routes to this same accepted-worker registry. It does not mint
or alter a native one-use link. On the exact native pairing request only,
the existing response-header filter redirects the native `Location: /` to
that first-party document; cookie and native request bytes are unchanged.
Native Home and upgrade traffic remain native. Non-upgrade responses forbid
browser connection reuse, rather than routing a second request on the socket.

The document challenges without granting access. Confirmation and every
bounded protected request register the exact accepted socket, then verify
the current browser cookie over counted OGD v3 anonymous/authorized probes.
Catalog, selection, conversation and Send make only their existing fixed
requests; an admitted Send is never replayed. A protected use finishes only
after its exact accepted socket closes and its relay records have retired.
Guest admission, socket/worker drain and the retained native owner proof
remain independent gates. Request/response bytes and credentials are not
stored or logged. A close or a verified queue acknowledgement is not proof
that native work finished or that it is safe to sync or stop.

There is no installed `oc-box web` caller or attach-only activation. All
current local composition tests remain distinct from host acceptance.

The iframe-free guest page offers **Refresh transcript** for its current
verified selection. It uses the same bounded, cookie-authenticated read as
the initial transcript and the short post-acknowledgment refresh burst. It
does not recreate the draft, retry Send, or authorize a different selection.
A refused or interrupted first read leaves Send unavailable until a
transcript has been verified. A failed refresh of a previously read
transcript labels it as the previous result. A new accepted selection waits
for the previous browser read to settle; late results cannot replace its
transcript. Browser read settlement is not evidence of gateway drain.

An acknowledged Send only establishes that native accepted queue input, not
that execution finished. An unconfirmed Send retains the current draft and
disables Send for that session for the rest of the guest document, including
across selection changes and successful transcript refreshes. The bounded
in-memory fence records only session IDs and fails closed at capacity. Drafts
still do not cross selections or survive a page exit. Refresh helps the
user inspect native history; neither matching text nor its absence in the
bounded window is a receipt or permission to replay. Before trying again
from a new document or another client, check the conversation in native
OpenCode. The fence does not cover other documents, browsers or clients.

The loopback-only browser smoke supports Chromium and Firefox with unmodified
native 2.4.1. Guest POSTs retain the exact browser `Origin` in both engines
using an origin-only referrer. The server still refuses a missing or opaque
origin; the browser forwards neither the path nor the grant in a referrer.
Named sign-in and native browser requests are unchanged.

In two separate fixture owners the smoke checks native pairing, explicit
confirmation, catalog and transcript, and exactly one text-only native Send
and completed local provider request per owner. The second case explicitly
fails the first transcript read and drops the Send receipt after native
acknowledgement. It does not replace native requests or responses, and does not
rely on a browser refusing to retry an idempotent GET. It checks manual
recovery, preserved drafts on
refresh, stale-draft isolation when switching sessions, the sticky Send
warning, and protected refresh refusal after native cookie loss. Both cases
compare the native queue-acknowledged message ID to retained history, verify
spent-link refusal and require exact relay drain before releasing the
fixture owner. Outer container inspect and exec are substituted.

This is private native/browser composition evidence only. It does not change
the ordinary iframe, enable guest or named activation, or constitute
installed-launcher activation, external Podman, real-provider, production
owner-shutdown or managed-history acceptance.

## External prerequisite: empty private Podman store

The source-pinned preflight is intentionally narrower than a chat runner.
Use two trusted checkouts (a reviewed runner and a separate, clean,
full-history runtime candidate) on a disposable non-root x86-64 Linux host
with only loopback up and no other network interfaces. Use an owned private
disk-backed parent outside both checkouts. Do not run this inside oc-box or
another container.

```bash
python3 -I -S -B /path/to/runner/tools/preflight_web_studio_guest_podman.py \
  --source /path/to/candidate --expect-commit FULL_CANDIDATE_COMMIT \
  --work-dir /path/to/private-fixtures \
  --opencode-v2 /path/to/pinned-opencode-2.4.1-linux-x64 \
  --confirm-disposable-host
```

The runner reuses the history fixture's Git/runtime and donor checks,
verifies the input OpenCode artifact by SHA-256 without executing it, and
allocates a new private graphroot, runroot, volume path, config, temporary
directory, and `XDG_RUNTIME_DIR`. It checks actual local/rootless overlay
selection and zero image/container counts using only `podman info`, both
with the private selectors and through the real owner's sanitized
environment envelope. It forwards no ambient runtime bus address, Podman
endpoint, provider configuration, workspace, or credentials. An info query can
initialize empty engine bookkeeping; it is not a byte-for-byte read-only
probe of the fresh store. A store/profile refusal is not permission to
substitute the usual user runtime or storage.

The runner prints the new directory's basename under `--work-dir`. It
retains it on failure as well as on success. A success report in
`studio-guest-preflight.json` binds the source and artifact hashes and
explicitly says `empty-store-only`, with no external chat acceptance. The
directory is evidence, not a reservation to resume or an input to another
fixture's cleanup. The preflight creates no image, container, volume or
native owner; it never removes resources or starts the managed Gateway.

The local browser fixture cannot be promoted just by removing the
substitutions. Its fixture-only native setup and history inspection currently
dial the native loopback socket directly, and the no-tool provider is also on
host loopback. A real network-disabled owner needs a separately reviewed,
pinned offline synthetic image, an in-container provider, and bounded setup
and observation through that exact owner's private endpoint. General launcher
provisioning can pull/install and set up networking; the other fixture
cleanup paths are not authority to apply that lifecycle here. The real chat
runner must also hold the original owner/lock on uncertainty instead of
unwinding the local smoke's owner context. An observed stop intent can
invalidate the lease that a positive drain requires; losing that evidence
must not be treated as a successful drain, history sync, or container stop.

The private foreground result holder separates a raw client exit (including
an explicit unknown or a signal status) from transport drain. Only an
observably pending join allows another check of the same handle. An
interruption or unverified outcome is sticky for that result. The holder
does not exit the owning context, convert a status to success, clear
durable state, sync history, or stop the native owner.

The private caller must keep the original handle and owner/lock scope on
`False` or interruption. A join timeout permits only another observation of
the **same** drain; there is no replacement. Do not raise a false verdict
through normal owner context unwind. Even `True` does not prove that native
application work stopped or that history is ready. This is why the private
API has no automatic cleanup/context exit and is not connected to production
ownership, stop, history sync or container lifecycle.

### Post-drain owner review (unserved)

`_RetainedRunResult.review_post_drain()` checks the exact foreground result
holder, original lifecycle-lock scope, managed binding, worker registry and
sealed native owner worker. It requires verified transport drain on that
binding and a known raw result, then brackets a fresh original-owner
inspection with two read-only checks of the original stop token. A fresh
`OWNER_VERIFIED` result is evidence for a later **read-only native check**:
it does not attest native work settlement or authorize history sync, EOF,
retirement, container stop or a successful exit. The original raw result is
unchanged, including nonzero and signal exits. The observation is not cached
as authority for a later operation and is not atomic with external changes.

`WAITING` means the same transport join is still pending. `REFUSED` indicates
wrong phase or a substituted/foreign scope; `REVOKED` requires an observed
valid stop-token change after a verified drain. `UNCONFIRMED` covers an
ambiguous drain, unknown raw result, invalid or uncertain control state, or
failed/interrupted owner observation. Observed losses on the owning result
are sticky. No verdict consumes a stop request, clears startup uncertainty
or unwinds the owner. Synthetic tests exercise the real retained result and
owner proof with a mocked listener and inspect and an original local pipe
child. They leave the child's control pipe and the foreground lock held.

### Unserved foreground coordinator

`web_studio_guest_owner_coordinator.ForegroundGuestRun` joins an already
sealed original owner, its unused private Gateway and that Gateway's exact
retained result. It cannot adopt an already-started Gateway or start a
container, native worker, or listener. A caller that already retains the
original lifecycle scope can durably arm it before asking the existing
Gateway to start. Arming and the active check use fresh observations of
the exact same owner; a prior record cannot supply either.

On client exit the coordinator captures the raw result once and permits
another bounded observation only of the same pending join. Verified
transport drain, positive post-drain owner review and another live check
under the durable fence can produce `READ_ONLY_NATIVE` for the exact
identity. This is an observation for a separate read-only settlement check,
not a cached grant. A stop race or missing evidence retains the original
scope and leaves the durable record in place. The coordinator has no cleanup
path and does not advance to retirement or write host history.

The unserved guest `Owner` withholds the ordinary Unix controller and
ambient `CONNECTION` from startup. Both `info` and `attach` would disclose
the native credential, which can outlive either counted lease; a zero
counter cannot repair earlier disclosure. Stale guest control handlers
refuse before refreshing metadata or replying; ordinary owners are
unchanged. The guest does not call `wait_clients()`, which would invalidate
the live original proof by setting `closing`.

`ForegroundGuestRun.work_fenced()` can re-observe the host holders after
the same bounded Gateway drain, under the exact lifecycle lock, original
foreground context (not a copy), and fresh durable/stop-token review. It
requires the original controller to have remained unpublished, the
original listener and acceptor to have retired, and the same fenced worker
registry, relay activities and Studio admissions to be drained. It returns
the original identity only, not a credential, process-reap verdict or
authority to send a request. This accounts for launcher-admitted holders,
not independent engine administration or in-container native work.

For the original native 2.4.1 owner, that observation by itself carries the
fixed `live-queue-and-claims-unverified` history refusal. Two empty
active/jobs pairs from `workspace_service.wait_history()` don't establish that
the inbox is empty or that persisted execution claims have settled. The native
2.4.1 Send fixture demonstrates queued input alongside an empty active map.
The inbox GET is per session, not a complete execution-claim census. The
durable `history_source_database()` checks inbox and claim rows, but its
reviewed profile is 2.3.0 and requires `schedule`; 2.4.1 uses `automation`.
The 2.4 post-stop Reader guard is not a live claim validator, and its checks
intentionally allow some outstanding work. Do not start that Reader or the
quiet-source lease for this stage. Admission needs a bounded validator for
the live 2.4.1 queue and claims, bound to the exact original owner and its
counted connection with all native-work admissions fenced, before reusing
the checked live export path.

`web_studio_guest_live_history.observe_quiet()` is an unserved in-namespace
piece of that check. It requires a separate witness that keeps the original
stock child, authenticated endpoint, trusted store and all native-work
admissions fenced for the whole observation. It brackets a read-only
SQLite snapshot with two empty foreground/jobs pairs, checks the exact
native PID, and verifies that PID holds the same DB, WAL and SHM inodes.
The snapshot requires the exact 2.4.1 session/inbox layouts and the audited
`automation`, job, KV and machine layouts. It refuses all inbox items,
execution claims, outstanding busy/compacting state, jobs (including terminal
jobs), automation rows, and separately tracked video or machine work.
It reads the original WAL through `mode=ro`, not `immutable=1`; any observed
external commit during the samples refuses. SQLite's shared-memory read
coordination is not a history write. This is a bounded observation, not a
transaction spanning native activity, an export, or later teardown.

The focused `tests/smoke_web_studio_guest_live_history.py` probe in an isolated
loopback namespace used the pinned stock Linux x64 2.4.1 binary (SHA-256
`ec93043f18f8a6b4d8e71ec9260e292ba6f91b66b142782135d40f0b58b0c152`).
It observed the genuine quiet PID/store and refused the wrong PID, store and
missing fence without writing to that store. A separate synthetic WAL fixture
refused committed-but-uncheckpointed inbox, claim, busy and terminal job rows,
and detected a commit between two empty API observations. These are native
and SQLite checks, not Podman/host acceptance.

After positive drain review, `ForegroundGuestRun.checked_history()` can now
attempt one private prepared-resident exchange. The original host custody
rechecks `work_fenced()` at the request, both phase-specific grants, and
receipt acceptance. Inside the guest the prepared supervisor rechecks the
original native child, exclusive process census, pinned DB/WAL/SHM and
authenticated endpoint. The quiet sampler brackets the existing paginated
inventory and checked exports, under a single read-only SQLite data-version
observation. The bounded reply crosses only the original private pipe and
is revalidated for matching native transcript identities and directory on the
host. This is **checked source history**, not a host archive receipt or
authority for native EOF. No partial payload, replay, ordinary live
connection, standalone source or Reader may satisfy this handoff.

The host-only `web_studio_guest_host_history.archive(run, checked, deadline=…)`
consumes that exact in-memory receipt once under the original drained owner.
For nonempty history it pins the expected stock binary and existing native
host database, uses the ordinary archive ID/provenance transformation, and
verifies native export readback in the workspace controller directory. It
imports only positively absent archive IDs through sealed stdin, never
deletes or replaces an existing host session, and refuses a changed archive.
Acknowledgement without matching readback, partial writes, or an unconfirmed
native destination command yield no receipt or retry. This is not a transaction
with unrelated host clients; the service-record check and inode checks do not
lock out direct same-user native activity.

On the paired foreground path a `HostHistoryReceipt` now requires both native
readback of the complete batch and publication of private `history/` provenance
and `sessions-v2.json` under the original lifecycle lock. The exact archive
bytes back the checkpoint digests. The complete inventory advances `sessions`,
`missing` and the latest unarchived root, without dropping prior host archive
associations. A refusal before publication, including incomplete native
readback, leaves the prior checkpoint and local provenance unchanged. File
publications are not a transaction with the native store or one another: an
interrupted local pass can
leave new verified provenance without a new checkpoint. Conflicting saved
provenance is not replaced.

A genuine second launch with a changed transcript still refuses, even when
the prior native archive matches its trusted checkpoint and provenance file
exactly. The checked source is not enough to authorize a write to that ID.
No new host archive in the rejected batch is imported, and the previous local
checkpoint is not advanced.

Only a checked candidate that disagrees with a saved private archive triggers
the `_review_repeat` verifier, for the first target that refused the batch.
It requires the latest checkpoint's exact ID mapping and
digest, reads the bounded private archive bytes and validates the source and
archive identities. It independently checks the exact controller row and
compares a fresh stock export from the already pinned host store against the
prior transcript and audited native import projection. `unchanged` and
`changed` describe the new private projection bytes only after that native
comparison succeeds. A missing legacy binding, file or usable digest (or a
write-intent marker) is incomplete. A disagreement in the canonical mapping
or private file is distinct from an independently missing, moved or differing
host archive. An observed file change or database commit during review is
concurrent change, not a conflict result. No check searches for another store
or accepts matching timestamps as transcript proof.

The private comparison gives the original foreground refusal a fixed
`repeat-check` category and message, with no IDs or transcript data. Every
result is still a refusal without a history receipt; it neither publishes
local state nor dispatches a native archive write or finalizes the owner.
Its readback uses the existing standalone export contract, not an
operating-system write fence. The checkpoint does not record a historical
store identity; the verifier reports only what matched in the selected store
at the observation. It is not a native revision token or a lock against
simultaneous writers. Native atomicity, cooperating older launcher exclusion
and exact-source validation remain separate prerequisites.

The published `history_overlap_writer` profile adds independently qualified
create-if-absent and one-shot export on pinned stock 2.4.0/2.4.1.
`tests/smoke_history_overlap_create.py` captures the native contract: a second
import at the same ID conflicts, and keeping the old message IDs while changing
only the session ID collides. Sealing the candidate bytes and recording an
`expected_prior_digest` in `history_write_intent` protect the input and retain
evidence of uncertainty, but neither makes native import conditional on that
digest. Likewise, child inventory, prior export, an absent shared-service
record, the workspace lock and database inode pins do not exclude an
independent host edit or a newly linked child between a check and a recursive
delete. Import after delete is a separate commit and can fail even without
that race. The ordinary serial delete/import route is not a Studio fallback.

A staging store can verify the stock native projection without touching the
destination; it cannot safely publish that projection to the existing host
ID with the qualified ABI. Replacing the whole live database bypasses the
pinned destination and can discard unrelated writes or split existing
connections from the published database and its WAL. Applying a staged diff
to the native schema would instead introduce a new native database writer.
Neither is an approved publication step.

The approved stock-only design uses append-only archives for successive
launches. The original workspace session remains the logical identity. After a
checked history change, oc-box creates a revision with fresh native session,
message and independently keyed part IDs. The oc-box history view follows the
latest verified revision. Existing native links, favorites and edits stay with
their original rows, and stock OpenCode may show more than one revision.

The whole checked batch needs independent native readback before publishing
its history pointers. A partial or uncertain import leaves the prior pointers
in place; retain attempted and verified IDs privately, without retrying,
adopting or deleting rows automatically. Leave the legacy ID and digest
association intact. Keep the existing source, destination and terminal drain
checks.

This design remains unimplemented. Before enabling revision writes, establish
an enforceable, durable boundary against older writers on existing workspace
registrations and the same native host archive store, including after verified
workspace release. The current lifetime fence and legacy write intent do not
provide that boundary. Same-ID native replacement remains unavailable with the
audited stock contract.

The receipt is not a retirement grant. A complete exit still needs a fresh
source-stability check before native EOF, the original no-force retirement
receipt, and exact container stop/fence completion.

### Prepared resident handoff (unserved)

The private coordinator can now take the exact `HeldResidentOwner` returned
by [`start_prepared()`](web-studio-guest-owner.md#unserved-fixed-prepared-carrier)
in its original foreground lock context. The handoff retains the producer,
exclusive exec custody and the existing pre-spawn durable arm; it does not
reconstruct the arm from disk, enter ordinary `Owner`, install a legacy child
or connection, or reuse the force-capable `guest-proof-lease`. It reviews the
same lock, stop baseline, registry, passive container generation, pinned
mount roots and original exec with `WNOWAIT`. The prepared owner can reserve
only one private Gateway handle. The generic resident carrier and copies of
the held scope cannot supply that handoff.

The prepared handoff does **not** yet activate ingress. Its carrier can
remain alive retaining its native child even after that child exits. The
sealed readiness record plus host exec liveness does not prove that the
original native PID still owns the endpoint at relay admission. A start
attempt therefore fences the handle before reserving a socket, starting an
acceptor, or dispatching a relay. There is no positive Gateway drain or
native history review on this outcome. The existing native-default and
legacy fixture paths are unchanged; no worker receives a copied lifecycle
context or a new engine selection from the prepared holder.

The missing bridge must bind live native peer identity to the original
resident custody and counted relay admission on the same captured engine.
Verified holder drain, native settlement, checked live export and independent
retirement approval remain separate. Neither an armed Gateway handle nor
receipt bytes authorize history sync, native EOF, or container stop.

### Required changes before any guest lifecycle activation

- **Move the guest owner out of the ordinary unwind path.**
  `oc_box.launch_environment()` enters `workspace_service.Owner` in an
  `ExitStack` and calls `stop_container()` from its outer `finally`. Also,
  `Owner.__enter__()` calls `shutdown()` on startup failure. A separate
  foreground guest coordinator must retain the exact owner, gateway and
  lock on startup/drain/retirement uncertainty and must not reach either
  ordinary cleanup path. Do not change the default iframe, raw native
  routes, or named sign-in to route around the missing coordinator.
- **Fence and account for all owners of native work.**
  Preserve the guest-only controller and exact holder fence through the
  resident handoff; do not add an ordinary fallback. In
  `oc_box.launch_client()`, `wait_history()` and `sync_sessions()` follow
  `wait_clients()`; do not call this sequence from a managed result. Check the
  exact private native owner, jobs and queue settlement, and use the
  existing checked exports before retiring the live source. A transport
  receipt, an idle observation, or a provider result alone is insufficient.
  Do not fall back to a restart or automatic persisted Reader recovery.
- **Make exact owner EOF and wait a no-force guest operation.**
  `GuestOwnerProof.retire_worker()` closes the exec stdin and verifies its
  wait; it does not hold a managed retirement decision.
  `workspace_service.Owner.shutdown()` revokes the proof and closes handles
  even on missing retirement acknowledgement. More importantly,
  `opencode_v2_io.server()` can issue `SIGKILL` on its inner timeout even in
  the `guest-proof-lease` branch; rejecting a forced result afterward does
  not make the action safe. An [unserved no-force native monitor](web-studio-guest-owner.md#unserved-native-no-force-monitor)
  covers one exact local child and retains its handles. An
  [unserved startup seam](web-studio-guest-owner.md#unserved-resident-startup-observation)
  now checks the already-held native child before handing it to that
  monitor. The [unserved admission controller](web-studio-guest-owner.md#unserved-resident-retirement-admission)
  distinguishes explicit retirement from control loss and keeps local reap
  separate from receipt delivery. None runs in the current worker
  entrypoint. The host reader is also unserved: an actual durable
  scope producer and resident exec supervisor must preserve its
  exclusive receipt/reap custody. Do not call ordinary shutdown or
  attempt retirement again.
- **Make explicit stop and crash recovery obey a durable guest fence.**
  Ordinary explicit stop publishes `request_stop()` before admission and
  can call `_stop_selected()` even on a control error. That ordering does
  not authorize a managed shutdown. `workspace_control.mark_uncertain()`/`finish_transition()`
  are start-transition state, not a guest retirement transaction, and
  `unchanged()` correctly refuses persistent uncertainty. The launcher
  consumer below is refusal-only; a managed final stop still needs its
  own positive evidence.

### Unserved durable guest lifetime record

`web_studio_guest_durable_fence` records one already-running verified
workspace, full container ID, exact `StartedAt` (including nanoseconds),
and original owner generation. A future running generation cannot be
armed before its exact `StartedAt` is known. The private cold-start
orchestrator reserves the same slot durably while the original is still
stopped. Its empty slot refuses ordinary routes. Only the exact original
foreground reservation can publish `armed.json` into that same inode
after independently verifying the new running generation; the slot is
never absent between start and native spawn. Interrupted or refused
handoff does not authorize reopening it. There is still no installed
command to arm or advance a managed slot.

In the original foreground lifecycle flock, the primitive reuses the
validated workspace and control files, admission flock, and marker writer.
It then creates the private `managed-guest` directory and publishes
`armed.json` before any managed work. The directory entry, exact record
and containing directory are synced. `retiring.json` precedes retirement
effects; `receipt.json` requires a separate trusted verifier of the
original exec, exact receipt, EOF and reap, bound to the same in-process
ticket. These files are exclusive-create, never replaced or removed.
There is no reset, reopen, retry, or automated recovery.

Only a current original owner proof under the original lock yields an
`ACTIVE` observation. Other readers report `UNRESOLVED` even if they can
read an affirmative receipt. Visible records do not prove a successful
fsync, live worker, authorization, history result, stop or engine action.
An incomplete record is uncertainty, not absence. The old
`history-stop.json` is neither advanced nor cleared by these operations.
The primitive compares its current token with the captured baseline, so a
newer stop intent remains independently visible and refuses advancement.
It does not consume, fulfill or acknowledge that request. A future host
protocol must decide how to honor new intent safely without treating a
changed token as authority to send native EOF or stop a container.

After independently verifying the same passive container stopped and
rechecking the preserved history, the original owner exclusively creates
and syncs `managed-guest-release-pending.json` in the pinned workspace
directory. It binds that obstruction to the run, exact active slot inode
and checkpoint. The owner writes `stopped.json`, moves the whole slot
without overwrite to `managed-guest-finished-<generation>`, and syncs
the workspace directory again. While holding the same route, admission
and stop-intent writer locks, it rechecks the moved slot, exact stopped
record, original registration and stop baseline before unlinking only the
pinned obstruction. The unlink is the final admission effect; there is no
post-unlink fsync or verification. The evidence and move are already
synced, but loss of that final unlink in a crash can leave a completed
stop fenced. A surviving obstruction refuses even next to intact stopped
evidence. Readers do not clear it or use it to authorize EOF or an engine
action. This guards new releases by participating callers; it does not
reconcile earlier unguarded moves or prove power-loss behavior on every
filesystem.

### Participating launcher consumer (refusal only)

For `start` (including implicit start), `stop`, `web`, `reset`, `terminal`,
`sync`, `purge` and `repair`, the launcher resolves the original ID or project
before the backend or native probe. `start` checks before auto-update too. It
pins the no-follow registry directory and file under a shared directory flock,
compares the pinned JSON with the original selection, and refuses any
`managed-guest` or `managed-guest-release-pending.json` entry, including
a torn record or dangling link. An unverifiable or substituted
registration refuses. The refusal does not publish or clear stop intent,
alter the slot, attach to the managed owner, unlock credentials, or call
the engine or legacy stop fallback. This does not implement a managed
stop-request protocol.

The shared gate spans ordinary dispatch, including early preflight,
ordinary attach and the existing V2 `request_stop()`/admission sequence.
Stop rechecks inside admission and again before any legacy fallback.
Owning routes recheck before and after the ordinary nonblocking lifecycle
flock, without rescanning selectors or adopting a replacement registry.
Arming takes the same directory inode exclusively **after** acquiring
the lifecycle flock and **before** admission or the marker writer.
Ordinary start must not wait for the lifecycle flock while holding the
shared gate. Ordinary explicit stop still does not take that flock.
Directory locking creates no new host file; incompatible locking or an
unsafe registry is not verified absence. For an initially unregistered
project, ordinary preflight can run before there is an ID. A successful
fresh registration is gated before launch. The invocation does not
rescan and adopt a different workspace that appeared during preflight.

With a stable genuine absence, ordinary V1/V2 lifecycle behavior remains,
including the V2 stop token/error semantics and separate attach and
maintenance paths. Existing V2 web takes one ordinary controller
observation inside the gate: a positive observation stays attach-only
without a native startup probe, vault unlock or owner lock. Losing that
controller does not become an owner launch. An owner that appears after
a negative observation can cause ordinary nonblocking owner contention;
there is no second classification into a different route. The observation
is not an attestation of the native peer. A managed attach still needs
original-generation and holder proof. Read-only dispatch such as status,
list and help is not routed through this guard.

### Actual writer coverage and remaining gates

| Route at this source | What can affect a managed run | Coverage |
| --- | --- | --- |
| Owning `start` and `web` | `_locked_workspace_command` can refresh/write the registry. `launch_environment` starts or creates and prepares the environment, starts `Owner`, and stops in `finally`; live exit can invoke `history_recovery.recover`, which stops and restarts the pinned container for a Reader pass. | Refuses before ordinary dispatch. No managed ownership is activated or allowed to unwind through that `finally`. |
| `start`/`web` attach and default native V2 `terminal` | Attach uses the existing controller and native session; browser proxying and native clients or shell activity can change the live session. They do not own a stop or a new container. | Refusal-only guard, without taking an owner lock or falling back to owner startup. Existing connected clients are not closed by the guard. |
| `reset` | After profile, credential and project checks, `remove_resources(keep_home=True)` force-removes owned containers, then ordinary launch can create/start a replacement while retaining home. | Refuses before those checks or effects; normal reset keeps its project-marker recheck. |
| `terminal --maintenance` and default V1 `terminal` | `maintenance_terminal` runs a shell in the existing container and may start it and stop it in `finally` if previously stopped. It never creates a replacement. | Refuses before backend or maintenance host environment selection; absence retains the owner lock and same shell path. |
| Explicit `stop` | Separate short admission and `_stop_selected`, with an ordinary control-error fallback outside short admission. | Both paths require the held shared route and exact registration. No managed intent is sent or consumed. |
| `sync` | `_locked_workspace_command` enters `launch`; `launch_environment` can start/prepare a container in history-only mode, use a V2 history-source lease, sync history, and stop on exit. `sync --persisted` is the same command and passes the same gate. | Checks the selected registration before backend or runtime probing and holds the shared route gate over launch, history-source teardown and final stop. Refusal does not attempt another history route. |
| `purge`, including dashboard workspace purge | `purge` can start for history capture, stop in `finally`, force-remove resources, and delete the registry directory itself; `--all` and session deletion add destructive scopes. The reviewed dashboard runs the same command in its child. | Checks the selected registration for every variant before backend, profile, confirmation or cleanup. The gate pins the original directory through ordinary deletion, including stale plain purge by ID. Recursive `--all` additionally requires verified absence across the selected registry. |
| Workspace backup and full/portable restore | `backups.make_backup` may stop an existing running source even for portable capture. `_restore_workspace` does not replace that source: it requires an absent/unregistered destination, creates a fresh registry ID and owned resources, and rollback targets that new transaction. Recovered registry files are evidence only. | CLI and reviewed dashboard workspace backup hold the shared gate for the exact existing source before backend work and through stop, capture, image cleanup and publication. Host-only backup and read-only archive inspection do not select a workspace. Restore remains a separate fresh-target transaction; its authorization and rollback checks are unchanged. |
| Other writers | `repair` now passes the same selected-registration gate. Credential-policy writes can change the registration without invoking the engine. Direct dashboard/native borrower paths, session import/archive/delete and sharing/attachments have their own admissions. `--uninstall --full` still has no public executor; launcher-only removal does not remove workspace resources. | Apart from `repair`, not covered by these launcher gates. Future admission must separate read-only review from mutation and must bind to the exact original registry or native lease, not merely a matching name. |

#### Recursive purge and the registry gate

`purge --all` still selects and deletes only one workspace, but its project
tree can contain another registered project. The earlier parent-only gate
reached the purge dispatch in a synthetic nested-armed fixture without
calling the destructive body. The registry-wide guard now refuses that
case before backend work, without guessing which registered projects
physically overlap.

The guard pins the exact `state_root()/workspaces` directory without
following links and holds an exclusive flock through deletion. It checks
at most 128 entries, all valid registrations with no `managed-guest` entry.
Any visible or unverifiable slot, invalid registration, unsafe directory,
or oversized inventory refuses the whole operation. It verifies
descriptor lock ownership and rechecks the pinned inventory before
dispatch and again after confirmation, before entering the purge body
that stops in `finally`. There is no new file, state repair, or fallback
to a smaller purge.

Arming holds the same registry inode **shared**, before its per-workspace
gate or control admission and through durable slot publication. It still
requires the original lifecycle lock. In the other direction, bulk purge
takes the registry lock **before** its shared workspace gate and only
tries the lifecycle lock nonblocking. Ordinary single-workspace routes
do not take the catalog lock. Ordinary registration churn does not
become managed admission; an observed catalog change before destructive
work refuses the bulk operation. Any future path that could publish or
relocate a managed slot must participate in this same registry gate.
The guard does not freeze unrelated ordinary writers, lock HOME, or
attest another state root, store or filesystem alias. Filesystems that
cannot provide verifiable directory flocks refuse this admission.

#### Workspace backup source custody

The workspace backup gate is shared and taken before the existing nonblocking
lifecycle lock. The ordinary CLI still does backend preflight before the owner
lock; the reviewed dashboard still verifies its approved record under that
lock before backend work. The CLI's existing verified identity refresh may
re-pin the same registration once under its actual owner flock, only for the
project-identity fields and on the same held directory. Other record
replacement refuses. No review, credential capture, key prompt, or archive
authorization moves into the gate. It neither initializes control state nor
publishes stop intent. Approval flows and genuinely unfenced output remain
the ordinary backup behavior. The [standalone host migration paths](../guides/backups.md#move-a-workspace-and-its-host-settings)
and fresh-target restore are not workspace-source admission.

The gate serializes cooperating routes; it does not exclude unmodified
older launchers, a re-exec into a nonparticipating version, direct
Podman users or out-of-protocol filesystem writers. Legacy admission can
still succeed while the foreground lifecycle flock is held. Activation
needs a reviewed compatibility boundary, actual managed stop and recovery
policy, and clean external-host acceptance. The local file, fsync fault,
process-death and mocked launcher tests do not establish power-loss or
live engine behavior.

The reported full suite on base `49b9f27` ran 4,015 tests with 257 skips
and one error: the `malformed-registry` case of
`test_saved_inline_badges_precede_backend_status_and_do_not_decorate_pipes`
failed in the early workspace lookup. The later `9c44b88` source includes
the separate registry-shape and diagnostic-ordering fix. The sync/purge
consumer keeps that ordering: an identified malformed row can reach the
ordinary backend diagnostic only after checking absence on that exact
registration. This does not revise the historical full-suite result.

## Evidence boundary

The existing OGD v3 host gate was reported passed for transport source
`a70b4948b1284c1c26024f2c552cb3cf0b22189d` on no-NIC Fedora 44/rootless
Podman 5.8.1 with the fixture storage using default labels. That result does
not cover this composition. Its local tests use a synthetic original owner
registration and loopback backend with real listener, worker threads and
private subprocess pipes. They are not native/desktop/Podman or integrated
owner-shutdown acceptance. Review these exact components and separately
validate the live composition and lease retention before any route or
lifecycle activation.
### Shared retained foreground launch

The combined private integration can hand the explicit retained workspace
lock to the prepared native producer. The retained scope keeps the original
producer before it attempts a spawn; it does not enter the ordinary owner
context or publish a legacy Unix controller. After selecting that path, the
same owner cannot fall back to ordinary startup. Ordinary release does not
retire or unlock an attempted resident run. The matching resident Gateway,
checked history and explicit retirement results still have to complete the
installed launch before public activation.

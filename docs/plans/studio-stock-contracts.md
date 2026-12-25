# Stock runtime contracts for full Studio

> **Removed:** the Studio release route and its acceptance profiles were deleted.
> This page is kept as a design record.

These are proposals and acceptance criteria. They do not enable a route.
The [installed browser acceptance](studio-manager-browser-acceptance.md)
still applies to the complete feature.

## Approved initial release scope

The initial release keeps new Studio history in the original workspace's
private OpenCode database. A Studio run does not import history from the
host mirror or publish to it. Verify the same stored history on a later
Studio launch; ordinary non-Studio synchronization retains its own behavior.
Keep encrypted workspace and session-tree backups, with separate host review
and verified results. Whole-workspace restore uses a fresh destination and
carries the private native database in the workspace archive.

| Original blocker | Initial release decision |
|---|---|
| Individual session-tree restore into an existing workspace | Defer both live and stop-first session merge from Studio. Keep encrypted session-tree backup and whole-workspace restore to a fresh destination. |
| First native terminal and retirement of its attachment | After separate host review, create one native session terminal before pairing on the same prepared owner, with competing creators excluded. Keep one attachment for dock, pop-out, resize and redock. Defer live detach and reattach. Verify normal owner shutdown separately. |
| Exact conditional session-tree deletion | Defer permanent tree deletion. Keep browsing, archive/unarchive and reviewed read-only tree inspection. |
| Generation-bound Podman volume removal | Defer workspace resource removal. Keep inventory and usage measurement. |
| Read-only host archive verification and older-writer exclusion | Defer repeat host-history publication from Studio. Preserve existing archives and their provenance. |

These are scope decisions, not acceptance results. The revised initial
release uses the distinct `studio-workspace-only-v2` profile for installed
workspace-only close, repeat native history, and encrypted backup and
whole-workspace restore. Require positive refusal and preservation evidence
for deferred session-tree restore. Keep the earlier stop-first profile, the
complete-feature contract, and their evidence separate.

### Deferred stop-first session restore

The private stopped-store check verifies the reviewed archive, original
registration and mounts, native project and empty-text subpath, quiet durable
state, and fresh ID availability without starting OpenCode. It does not grant
write authority.

The stock 2.4.1 server starts automation during `serve --stdio`; even an empty
automation table can cause a write to its leader record. The direct native
session import avoids the CLI's location request but still resolves and persists
the project before inserting a session. It cannot require the reviewed Git
identity and workspace scope as a condition of the import. The audited 2.4.2
source retains both behaviors. Reading back the intended new tree afterward
does not exclude an earlier change to unrelated project or session state.

Keep the stopped writer unavailable until a stock route can open the existing
store without initialization or background work and bind the reviewed project,
directory, empty subpath and fresh keys at write admission. Verify the stopped
store before writer startup, then check native import, readback, original rows
and exact writer cleanup. Missing or uncertain evidence cannot authorize
replay, deletion, or workspace reopen. This gate remains a condition for
future Studio session-tree restore.

The private native candidate exercises this command shape on synthetic
stores: `opencode session import-existing --capabilities` identifies the
atomic, bounded protocol; `opencode session import-existing --stdio` gets one
tree through EOF. The request names the exact existing database and expected
project scope. Its reply must come from the exactly reaped writer and identify
every approved fresh ID in order. Studio then compares the stopped database
with its same-lock baseline, including retained rows and empty permissions.
Capability, writer acknowledgment, stopped-store readback, and final release
are separate. The reviewed private writer requires a Linux host with verified
descriptor operations and procfs, an audited native catalog with no existing
SQLite sidecars, and a canonical origin-bound Git checkout. It checks the
opened database handles and dormant execution references under the native
transaction. The release still needs a positive capability check before the
original owner is stopped, a verified guest mount view while that container
remains stopped, and a qualifying stock binary.

For a restore requested from an existing Studio owner, the stop and restore
must share the original lifecycle lock. Keep the stop obstruction in place
while recording the stopped owner and creating the exact restore intent.
Clear it only after the new intent is durable and verified. A crash or
uncertainty leaves an obstruction that prevents another owner or retry.
Mount-namespace teardown and release of the original engine's rootfs
reference require separate positive checks before completing the restore.

The audited stock Podman 6.2.0 `mount` route cannot yet supply that
projection. It can change ownership in the stopped container's merged or
upper layer, and the final storage unmount uses lazy detachment. A native
catalog entry and a locally absent mount cannot rule out either effect.
Keep this acquisition route unavailable; synthetic projection and stopped
state checks do not qualify it.

The approved mount-free qualification uses the original private-home
database's host backing path and leaves the original Podman container
stopped. It applies only when the canonical registered host project and
original guest directory are identical. Keep that directory and the
reviewed native project unchanged in the import. The fixed host writer is
within the original database's raw-byte trust boundary, including any
credentials already in it. It must not receive separate provider credentials,
host configuration, or engine access. Qualify filesystem and process
confinement, exact writer cleanup, and unchanged original resources before
serving this path. A same-path match alone does not grant write authority.

## Work phases

| Phase | Owner | Completion criteria |
|---|---|---|
| 1. Baseline | Integration lead | Pin the private source and distinguish existing behavior, candidate workarounds, and unmet contracts. |
| 2A. Native guarantees | Host relay, native fixture, and independent dependency reviewers | Keep one terminal attachment through view moves; qualify final retirement, tree deletion, volume removal, and archive verification separately. For unavailable contracts, retain a focused upstream request and acceptance cases. |
| 2B. Installed acceptance preparation | Runtime, browser driver, and acceptance owners | Qualify the retained initial release actions and independent stock browser evidence. Keep the deferred one-shot restore work and its evidence separate. Run in parallel with 2A. |
| 3. Freeze and qualify | Integration lead and independent test reviewers | Verify the exact private source and artifacts, then require one complete installed Brave/Firefox and rootless-Podman acceptance run. Scoped successes do not replace this gate. |
| 4. Publish | Integration lead | After acceptance, fast-forward only `devel`, publish the exact verified GitHub and PyPI pair once, and compare anonymous public downloads. User testing follows publication. |

## OpenCode: observable retirement of one terminal attachment

Studio can keep one attachment during dock, pop-out, window-fit, and redock.
The original manager retains the transport and sole terminal claim. Moving
a view revokes its previous input and resize authority; it does not detach
the native client, replay queued input, or create a new terminal. This
workaround does not supply final detach or authorize reattachment.

Ask the host to type `CREATE TERMINAL` for the exact workspace and root
before allocating or pairing any browser endpoint. Enter alone continues
without a terminal for that owner. For an approved attempt, verify the empty
native inventory and selection, exclude competing creators, and bind the one
new PTY and shell on the same prepared owner before pairing. Refusal or
uncertainty after approval blocks invitation and never authorizes another
create, takeover, or replacement. The original paired document may separately
request `CONNECT TERMINAL` on that exact prepared PTY.

Stock 2.4.1's create request is unconditional. The pending launcher claim
serializes Studio requests, while the two empty inventory and quiet-source
checks observe the state before dispatch. Neither prevents a different
native creator from acting before the POST is admitted. Singleton readback
can detect a surviving competitor after dispatch, and a refused WebSocket
upgrade can occur after a shell has already been created. Keep first
creation gated until the pre-pair ownership and execution boundary is
qualified on stock. Test a competing request after the final empty read
and before the reviewed request reaches native admission; the competing
request must spawn nothing. Also prove that native startup cannot create
another terminal from inside that boundary. Verify the no-takeover attachment
and exact shutdown separately.

The exclusion profile must be established before native spawn and held
through binding. It must cover the effective startup code and config sources,
direct guest access to the terminal daemon, and the first shell's startup
files and environment. The stock prepared owner does not yet seal those
inputs. Empty process, job, and terminal observations cannot substitute for
that proof, so the production create path still refuses.

The local account that owns the rootless Podman engine and store is trusted.
Qualify competing callers from the workspace with its ordinary guest
credentials and capabilities, including access attempts through the native
HTTP listener, the daemon's pathname socket, and inherited descriptors.
The host account's direct control of its engine is outside that guest
boundary.

The private pre-spawn Terminal intent records the controlling-TTY approval
on the original prepared generation. If that owner also has a Send review,
the separate approvals must select the same root. The intent is not a
spawn grant: the host carrier and guest spawn-grant path still refuse it
until the original guest's enforcement can be held through BIND. An
explicit decline can continue without Terminal on the same prepared
generation; losing the review or its binding does not take that route.
The browser foreground consumes this original decision and does not ask
again after native startup.

The engine-side placement check holds the original init and the candidate
PID 1 through their pidfds. It compares their actual membership in the
original cgroup from the engine's view. The sibling can share the engine's
cgroup namespace even when the original init has a private one; a cgroup
path printed from inside the child is not the membership proof. The check
also requires separate, correctly rooted procfs views and non-propagating
clones of the same project and private-home mounts. An extra procfs alias
can expose the sibling's daemon path or descriptors even when PID translation
and TCP isolation work.

The pre-staging clone readback compares each mount with the original's
effective target and parent, including procfs masks and read-only protections.
It refuses new mounts and changes to mount options or backing. It samples
the same table again after the descriptor walk; this still requires
independent exclusion of mount changes. Later private cache, daemon, and
devpts placement require separate evidence and are outside this readback.

The separate read-only transition check pins the original root, project,
and private home before an issuer changes any mount. It requires exactly
those three original mount objects to become read-only in place, with no
other mount-table changes, and the same parked sibling mounts to keep their
writable backing. It requires the retained stop on both sides of the
readback. A failed or interrupted readback cannot be reused.
The check does not apply or restore mount flags. The issuer must separately
exclude alternate writable mounts and already-held aliases through BIND.

The daemon pathname observer checks that the pinned socket leaf is the
listening Unix socket held by the exact stock daemon. It joins the daemon's
process file descriptor, the kernel's socket identity and filesystem binding,
and two confined pathname readbacks. A merely bound socket or a replacement
observed at the old name refuses. The kernel reports a 32-bit filesystem
inode, so admission also requires proof that the issuer's fresh private
tmpfs cannot produce an alias through truncation or wrap. The registration
remains a metadata observation on the original home mount. These samples do
not exclude subsequent replacements or isolate registration from workspace writers.

The private CREATE connector uses the same authenticated TCP socket for
its native identity check and request. It sends one fixed stock Bash
request, with `--noprofile --norc -i` and the sealed Readline configuration;
it cannot retry after losing the reply. Before BIND, the first-shell
readback can corroborate the exact executable, loader mappings, working
directory and PTY, without accepting unrelated inherited descriptors. This
does not install any of the protection or prove the effective startup inputs
were sealed before execution.

The reviewed ELF closure covers initial loader resolution for the exact
OpenCode, embedded PTY daemon, and Bash. An isolated stock probe selected
the immutable daemon through `OPENCODE_PTY_BIN` and refused a missing path
without falling back to the cache. It reached the verified daemon but did
not create a PTY. OpenCode also mapped an embedded library from writable
scratch. A subsequent isolated launch mapped that exact OpenTUI member from
the sealed cache, with the cache anchored under the original root. It also had
the stock JavaScriptCore writable-executable JIT pool. Turning off JIT or
denying writable-executable memory removed the OpenTUI mapping despite
listener readiness. The placed carrier still has to exclude unreviewed
startup inputs and retain the original effective execution policy through
BIND. Keep the original managed configuration visible.

The parked-child OCI verifier requires a trusted binding between the original
running init, its effective filter and LSM state, and the child that will
execute OpenCode. Reading the installed filter count and hashing a saved
filter after startup do not establish that binding. Stock crun can hard-link
its saved filter to a shared cache; an alternative to a trusted creation-time
receipt would need exclusive workspace-writer exclusion over the whole
runtime root, shared cache, and original OCI input bundle from before init
creation through filter loading. The installed path retains the stock crun
root. With Podman 5.4.2, a one-invocation runtime-root override is absent
from conmon's exit callback and later ordinary stop and recovery commands;
successful `inspect` can still describe a container whose runtime cannot be
found by those commands. The stock shared root has not been qualified for
the required creation-time filter proof. A source-based proof would need
custody of the relevant shared cache objects from their creation, including
exclusion of earlier writable aliases held by other workspace processes.
Stopping the selected workspace does not establish that custody. The
protected supervisor, native owner, daemon, and shell recheck the two
effective x86 speculation controls; those readbacks do not identify
the program loaded by the original init.

A separate synthetic Debian 13.8 guest compared an ordinary start and a
traced start of the same container using stock Podman 5.4.2, crun 1.21-1,
and kernel `7.3.4+deb13-amd64`. The traced crun re-exec used its verified
detached read-only bind. The successful install's flags were `4`; the traced
program, saved filter, and both independent kernel readbacks matched all
1,165 instructions. Both starts kept the same mount backing and runtime
routing, then stopped and reaped after TERM alone. The result handoff reached
EOF, and both disposable QEMU processes exited normally before storage removal.
The sanitized receipt SHA-256 is
`511ece8871bbcb6938336d60d99b5ba16459bbe7f9b6ffc73988968e5cc667f0`.
This focused receipt does not qualify the production issuer: the traced
syscall-entry bytes were observational, and the load was independently
checked in the disposable guest. It does not establish writer exclusion,
Terminal CREATE/BIND, or the installed browser batch.

The same startup hold must protect path lookup as well as file contents.
This includes candidate config names that are absent, project and managed
inputs, executable caches, and exclusive access to the original writable
SQLite database and WAL/SHM lifecycle. A read-only alias does not protect
backing files owned through another mount or descriptor. Stock config
switches cannot stand in for writer exclusion or silently disable existing
integrations.

The candidate pre-pair check brackets its empty-inventory reads with the
same expected TCP listener. It requires the original guest's loopback-only
network namespace, a single socket descriptor on the native process, and
the expected IPv4 listener in the kernel table. This can refuse an observed
foreign connection or listener replacement; it cannot rule out in-process
code or rapid changes between samples. It does not activate creation.

Pre-pair ordering does not select an OpenCode release. The attach helper
checks the exact release and PID supplied by the already-admitted owner,
requires positive persistent PTY capability, and verifies the actual native
metadata, no-takeover attachment, and retirement behavior. A matching version
or capability flag alone does not qualify creation or shutdown. An OpenCode
release without this contract has no Studio terminal route. Keep the existing
audited native executable, storage, and recovery profiles until equivalent
proof is available for additional releases.

Normal shutdown of that newly created terminal requires the shell's voluntary
`exit 0` verified on its original native attachment. Verify shell and client
reap before checking history. Only the pinned native terminal daemon may
remain through that check; verify it is reaped after the original OpenCode
owner's normal EOF before the no-force workspace stop. A stock 2.4.1
synthetic-workspace probe exercised the native exit receipt and daemon reap.
Installed browser, guest-process, and whole-container release evidence is
still required.

**Request:** Add an authenticated, recoverable retirement acknowledgment
for one non-reusable lease on the exact daemon incarnation, session, and
PTY. Only report retirement once the native attachment is gone, its input
and resize capability is revoked, and it cannot reconnect. A read-only
query must recover the same result if the detach reply was lost.

**Acceptance:** Retire the reviewed attachment while keeping the shell PID,
PTY ID, and checkpoint. Reject delayed input, resize, and reconnect attempts
under its old lease. Demonstrate that a separately reviewed fresh attachment
replays the same PTY and checkpoint. Repeat with a lost reply. Controller
demotion, local socket closure, and shell exit do not pass these checks.

## OpenCode: conditional deletion of an exact session tree

**Request:** Add a bounded native preview and conditional delete for the
exact recursive tree. The preview binds the original store, owner
generation, root, members, parent edges, and scope to a short-lived revision.
Discover descendants across the store before checking scope. Refuse an
incomplete or foreign tree without disclosing foreign rows.

At the write point, rederive the closure and compare it to the reviewed
revision. Serialize this check and the all-or-nothing delete against all
native tree writers and work admission, including background jobs. Refuse
without aborting work or closing terminals if the tree is stale or busy.
Return a commit-bound receipt for the exact affected IDs. Provide read-only
receipt lookup after a lost reply; duplicate requests must not delete again.

**Acceptance:**

- Add a foreign grandchild after final review and before write admission.
  Refusal must preserve the whole tree and unrelated sentinels.
- Reparent a reviewed node without changing IDs, expire the revision, or
  admit queued work or a PTY. Each must refuse without effects.
- On the same owner, delete one exact approved quiet tree and verify its
  absence and preservation of the pinned Chat root and unrelated rows.
- Drop the reply after commit. Read-only lookup may verify the exact
  outcome; failure to verify leaves an uncertain result with no retry.

Managed drain, quiet reads, and directory locks do not make stock recursive
DELETE conditional. Studio can inspect a tree without authorizing removal.

## Podman: generation-bound removal of an existing local volume

**Request:** Inspect one exact named volume and return a comparison token
for the selected store incarnation, never-reused volume generation, and
verified backing directory and `_data` identity. Add a distinct, non-forcing
remove operation that requires the token. Check stopped and running
container references and managed mounts under native coordination that
excludes competing creates, mounts, attaches, and teardown, including from
already-open runtimes. Hold it through both metadata and backing removal.
Refuse unsupported existing volumes or stores; never fall back to name or
prefix lookup, force, or a store change.

**Acceptance:**

- Remove an unused reviewed generation in place; a prefix neighbor and all
  unrelated resources survive.
- Replace it under the same name and labels before dispatch. The stale
  token must leave the replacement and its data intact.
- Try to reuse the backing path from an already-open runtime after
  admission but before teardown. Its write must block or refuse. A backing
  identity that is already stale must give a no-effect refusal.
- Race a stopped container's attachment. It either wins and the remove
  refuses without effects, or the remove wins and the attachment cannot
  publish a reference to the removed generation.
- Lose the response after removal and create a replacement. Preserve the
  fence and report uncertainty; never retry based on absence by name.

Without this contract, refuse the Studio plan before removing either the
container or the home. Preserve the project, registration, and history.

## OpenCode: side-effect-free export of an existing host archive

**Request:** Read the exact, selected existing store and return a complete
native transcript from a consistent committed view. Avoid service startup
or discovery, initialization, migrations, recovery, checkpointing,
metadata updates, and any change to the database or its companions. Refuse
when the read cannot meet that contract. An atomic create under a fresh
native ID followed by independent verified export is enough for the
approved archive revision design; no same-ID replacement is needed.

**Acceptance:** Export from the main database and from a committed change
present only in WAL, excluding uncommitted content. Include missing
sessions, absent stores, incompatible schemas, and companion states that
would require recovery or creation. Verify that success, refusal, and
cancellation leave the database and `-wal`, `-shm`, and `-journal` presence,
identity, bytes, mode, owner, and timestamps unchanged. In a separate live
writer case, require a consistent read or busy refusal and attribute any
file changes to that writer.

## OpenCode: inspect the loaded default location without initializing it

**Request:** Add an authenticated read of the settled default location
currently routing unqualified requests on the original server. Return
its server and location generation, workspace scope, and resolved
project and Git identity. If the default is missing, building, stale, or
ambiguous, refuse without starting or waiting for a build, persisting
project metadata, or switching instances.

The reported identity must agree with the current checkout. Restore
needs a way to retain or revalidate that binding at write admission:
an earlier observation cannot authorize a write after invalidation,
reload, or a change to the resolved project. A cache-key listing and an
ordinary location GET cannot compose this guarantee.

**Acceptance:** On one original synthetic owner, exercise a cold default,
an in-flight build, a settled exact default, and a private location with
the same directory. Check that results do not initialize or confuse those
cases and leave the store unchanged. Invalidate the default or change the
Git identity after successful inspection; the stale binding must refuse
restore before it changes project metadata or creates a fresh session.

## Archive integration: keep older writers out at the original paths

Preserve the original workspace/root, registry paths, live host store,
prior rows, links, favorites, and edits. The approved fresh-ID approach
also needs an enforced boundary on both the native database and its
companions and the launcher's archive and checkpoint files. It must remain
effective after the publishing lock is released and fail closed if the
trusted writer stops. An API check cannot fence a legacy direct writer.

**Acceptance:** With pinned older launchers, demonstrate a synthetic
changed source reaching the old write route without protection. Repeat
with the proposed boundary via project and workspace-ID lookup, with a
launcher paused after selection, and with already-open writable handles.
Drain old writers before admission or refuse. Exercise attempts during
publication, after release, and after publisher restart or failure, with
the original paths still resolving. No legacy write may change protected
native or launcher records; legitimate edits must still work. Publish
the fresh revision only after verified native readback and durable
provenance publication.

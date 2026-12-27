# Upstream requests to OpenCode and Podman

Guarantees wanted from upstream, with their acceptance criteria. They come from
the design of the removed installed Studio, so "Studio" and "the reviewed
attachment" below refer to that design. These are proposals and acceptance
criteria. They do not enable a route.

## OpenCode: observable retirement of one terminal attachment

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

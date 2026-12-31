# Durable guest lifetime fence

[Documentation](../README.md) / [Design records](README.md)

The durable guest fence and its launcher refusals still ship. The private
managed Gateway they were built for has been removed, so where this page names a
managed slot, resident run or Gateway, nothing installed creates one.

## Unserved durable guest lifetime record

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

## Participating launcher consumer (refusal only)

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

## Actual writer coverage and remaining gates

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

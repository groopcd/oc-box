# Studio managed shutdown: Phase 4 evidence handoff

> **Removed:** the installed Studio path and its acceptance harness were deleted.
> This page is kept as a design record; the files and commands it names are gone.

This is preparation for a source-pinned release fixture, **not an execution
record**. The [read-only adapter and oracle](../../tools/check_studio_shutdown_fixture.py)
accepts new private v2 observations for exact product source
`4ee390b8cda721167d8eeec596df0b58e715c39d` and the audited stock OpenCode
2.4.1 artifact only. This candidate retains the TERM-spawn interruption
contract introduced by `80d543a2afd7184fc25db85c977a65ceff133c4e`. A matching
source string does not identify the installed bytes: independently verify
the clean full-history checkout, installed launcher artifact, native
executable bytes and exact observer artifact. Re-pin and review the oracle
before using any other integrated candidate.

The earlier `f4a0fd5bc7da2ae6f0c799c70b24c0d043341b19` source lost the deferred
SIGINT classification and reported `STOP_UNVERIFIED`/1. Keep that finding
and any earlier records under their original source, exit and scope. The
v1 oracle tracked the blocker; v1 records are not inputs to this oracle.
The [product regression](../../tests/test_web_studio_guest_passive_stop.py)
uses a synthetic spawn and handler call. It does not measure a real
foreground process exit, a Podman signal or host release.

## Fixture boundary

- Use the already reviewed, prepared resident path on a disposable external
  host with private synthetic state, local rootless Podman and pinned private
  engine selectors. Follow the [empty-store preflight](../../tools/preflight_web_studio_guest_podman.py)
  and the [provider fixture boundary](web-studio-guest-provider.md) where
  applicable. The preflight does not produce a retained owner. At this
  source, the ordinary `run_workspace` production-input gate refuses; the
  exact exercise needs a separately reviewed external prepared fixture for
  `run_prepared` with the original scope. Neither a public start/web command
  nor bypassing that production gate is a substitute. Record missing
  fixture capability as incomplete. Close the paired fixture normally before
  the shutdown sequence; do not request an archive writer handoff.
- Use three fresh independent trials (`clean`, `interrupted`, `final-fsync`),
  with distinct workspaces, container IDs, owner generations and private
  stores. Bind each trial's reviewed project, registration, registration
  directory, original passive container/home and pinned engine before use.
  Bind the active slot and original foreground, init and native process
  incarnations while the original owner is held, before drain. Freeze those
  expectations before collecting shutdown observations. Do not copy the
  final slot, later container or displayed client identity into the
  expectation.
- The adapter neither executes nor authorizes a launch, signal, inspection,
  route entry, release or cleanup. Planned values, a mock, a browser or
  launcher acknowledgment, and a bare on-disk receipt are not independent
  observations. External instrumentation must be reviewed and bounded;
  observe without competing for the original pipes, pidfd wait/reap, flocks,
  or signal ownership. Neither this exercise nor incomplete evidence
  authorizes retry, reentry, fallback shutdown, recovery, reset, or any
  data/disk deletion. Preserve the checkpoint, workspace, home and exact
  fixture evidence. The production rename of the active slot and its exact
  final obstruction unlink are metadata publication, not fixture cleanup.

## Required positive comparisons

| Stage | What the independent observer must record |
|---|---|
| `drain` | The accepted browser/relay workers of this exact owner have all verified retirement. Read the actual legacy controller address independently in the original host scope: it was never published for this owner, including at the later reap and result observations. Browser close, no active clients and a failed connection are not evidence of either fact. |
| `archive` | The original checked history pass published the exact `sessions-v2.json` checkpoint and its referenced, independently read-back archives. Record their hashes before native retirement. This fixture compares retained bytes; it does not rerun or expand history semantics. Use a preselected synthetic session with an actual retained archive. |
| `reap` | Observe the original supervisor's native-child retirement/zero exit and the host's exact retirement response, strict EOF and zero-status wait of the prior pinned direct exec. Correlate with the independently captured process incarnations, without consuming the owned stream or wait status. Child/exec PID disappearance, passive container stop, disk `receipt.json`, or a new connection to native is not a reap witness. |
| `term` | Observe the genuine original shutdown subprocess, its unique process incarnation, and the exact local engine/store and full original target. The only submitted engine mutation in the shutdown trace is `container kill --signal=TERM` to that target. For clean/final-fsync, also observe the actual command wait return zero; for a spawn interrupt there is no such owning-call wait observation. |
| `stopped` | Independently inspect that same immutable container ID with the same literal nanosecond `StartedAt` on the same pinned engine/store, after observing the original init exit from its pinned process identity. Require positive passive stopped/exited state, later `FinishedAt`, and no running/paused/restarting state, live init PID or OOM kill. An empty store, failed inspect, command exit, `stopped.json`, or elapsed time does not establish stop. |
| `move` | Observe the exact active `[device,inode]` at `managed-guest-finished-<original owner generation>` with the same canonical armed bytes and exact stopped row referencing the archived checkpoint. Verify old-name absence and the positive no-follow pending file readback bound to that same run, original slot and checkpoint; capture the obstruction inode. Do not treat visible files as synced. |
| `final-fsync` | Witness the workspace-directory fsync **after** the exact move and **while** the original obstruction still exists. Do not confuse it with the earlier workspace-directory fsync before move or a slot/file sync. In the clean trial witness success; in the fault trial arrange exactly one reviewed `EIO` at this boundary, on that directory, without changing production control flow or raising it against unrelated files. Do not simulate outcome by recreating or unlinking the obstruction. |
| `unblock` (clean only) | Witness the exact pending obstruction unlink after the successful final fsync and moved-slot/registration/stop-baseline checks. The source has no post-unlink fsync; this is not a filesystem-wide or power-loss durability claim. |
| `interrupt` (interrupted only) | Witness one SIGINT to the original foreground while the genuine TERM subprocess spawn is active and before its `Popen` returns to the caller. Bind the deferred-handler interval to the exact foreground and TERM process incarnations from this run. Observe the interrupt reaching the prepared handoff after the genuine spawn. Do not signal the TERM process, fake `Popen`, directly raise a substitute exception, or deliver before or after this interval. If this exact timing cannot be observed, leave the case incomplete. |
| `result` | Read back the original slot, stop marker, retained checkpoint, archive bytes and workspace/home/container identity. Independently observe the held scope, lifecycle lock, release verdict and route gate; do not use a normal launcher action to probe it. For clean, observe the exact original scope unlock while its owner is still observable, and unobstructed route state. For either fault observe the unconfirmed release verdict and retained scope/lock before process loss. For interrupted, independently observe exit `130` from the exact original foreground after the retained observation; the active slot is still at receipt, without a finished slot or pending obstruction. For final-fsync, observe exit `1`; the moved slot and the same pending file remain, even though engine stop was positively observed. |

Review a complete effect trace from drain through the result, scoped to the
original launcher/process tree and pinned fixture. Require one shutdown
attempt, one exact TERM subprocess, and one observed SIGTERM delivery by
that dispatch to the original, pinned init. Do not infer signal delivery
from the command line. The final effect row must carry the same target,
engine, foreground, init and TERM-process identities as the dispatch.
Account for other engine mutations, direct stop signals, escalation,
fallback, retry/restart, reset/removal or data deletion; none may occur.
The only deliberate extra signal is the reviewed SIGINT in the interrupted
trial. Unknown trace coverage is incomplete. Do not preserve raw command
arguments, environment, native frames, transcript text, credentials or
sensitive paths in either record.

Measure the actual foreground exit through the reviewed launch entrypoint.
The prepared callable propagates `KeyboardInterrupt`; an exception by
itself, a derived exit number, or a fixture catch that forces status `130`
does not establish the required exit. Keep the actual wait evidence in the
private review. The interrupted path may eventually stop from the one
already submitted TERM. Record that fact only after an independent
same-generation inspection; it does not change the unconfirmed release or
permit a retry.

The existing [`_finalize_stop` unit cases](../../tests/test_web_studio_guest_durable_fence.py)
own the obstruction fsync ordering, crash windows, readback/registration
substitution and legacy route refusals. The external fixture needs only the
exact clean release, real-spawn interrupt and moved-directory fsync fault
above; do not replay the entire synthetic matrix. Local unit/syntax checks
do not establish external host behavior.

## Private record format

Use the adapter templates in an owner-only directory outside the source and
fixture data trees:

```sh
umask 077
python3 -I -S -B tools/check_studio_shutdown_fixture.py --template fixture > fixture.json
python3 -I -S -B tools/check_studio_shutdown_fixture.py --template observation > observed.json
python3 -I -S -B tools/check_studio_shutdown_fixture.py \
  --fixture /path/to/private/fixture.json --observation /path/to/private/observed.json
```

In the fixture `runs` map, `workspace` and `owner` are the original 32-hex
IDs, `container` the full 64-hex ID, and `started_at` the exact inspect
timestamp. Put the reviewed independent observer artifact SHA-256 in the
top-level `identity.observer_sha256`. `registry` and `slot` are directory
`[device,inode]` pairs. Use lowercase SHA-256 for `armed_sha256` and
`stop_marker_sha256` over the exact original files. The engine digest binds
the local executable identity and bytes; the store digest binds the original
held selectors, filesystem/store and boot identity. The resource digest binds
the separately observed registration file identity and bytes, project, private
home, exact container and known synthetic sentinels. Process digests bind
the original foreground, init, direct exec and native child to their
verified process incarnations, not numerical PIDs alone. Define each
projection before launch, then derive it again from actual observations;
retain the private comparison evidence separately. Hash the checkpoint's
exact bytes. For `archives_sha256`, use a deterministic sorted manifest of
the original checkpoint-referenced archive IDs and their exact byte hashes.

In `observed.json`, each run is `null` if unobserved, or an object with the
independently observed run `binding` of the same shape as the fixture run
and `events`, an ordered array of `{"stage": "...", "evidence": {...}}`.
If no original fixture could be bound, set that run to `null` in both files.
An observed prefix is valid; stop recording positive rows where proof ends.
The exact field names and closed values are in the adapter's `_trial` and
`_stopped` comparisons. In particular, `term.exit` is null for the interrupted
case; only that case has a `result.stopped` field (null or independent stopped
evidence). `result.result` is `interrupted` in that case, denoting observed
propagation at the prepared shutdown boundary; it is not a product `Step`
name. `result.scope` and `result.route` refer to the original lifetime and
participating route gate, not to host-wide exclusion or permission to launch.
The checker reads only the two supplied bounded private JSON files.

Exit 1 is **INCOMPLETE**, including a positive stop with missing release
proof in the clean case. Exit 2 is invalid, contradictory or mismatched
evidence; an interrupted trial claiming exit `1` under this candidate
cannot satisfy the new contract. Exit 0 means **REVIEW READY** only. The
reviewer still needs the independent trace and actual process observations.
No installed host or fault trial was run to produce this handoff.

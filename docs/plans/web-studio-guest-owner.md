# Original owning guest proof (unserved)

> **Removed:** the installed Studio path was deleted. This page is kept as a
> design record; some of the files and commands it names are gone. The
> `GuestOwnerProof` in the first section remains. The separate modules and
> smoke tests named in the later sections have been removed.

An internal opt-in on `workspace_service.Owner` exercises the producer side of
one-use Studio's original workspace proof. There is no launcher or browser
caller. Legacy `lease`, named-only `named-lease`, native pairing and legacy
control payloads retain their wire formats. The proof does not enable named
mode or replace runtime-safeguard admission. The current proof profile refuses
guarded and named owners, devices, custom Podman arguments, a present controller
(including stale socket paths), and anything other than canonical stable
native 2.x.

Under the original exclusive workspace lifecycle lock, the host checks the
path and kernel flock, the unchanged production stop token, the exact workspace
registration and project identity. The existing strict running-container
inspection verifies the label, project and named-home bindings, no port
publication, the full container ID and its actual `StartedAt` generation. Once
captured, inspection and the guest proof worker use that immutable ID; they
never fall back to the mutable name. Before spawning, the host also holds
short workspace admission. A stop published during admission can still race
an already-admitted spawn; readiness rechecks the token before publish.
Inspect and the owner exec use the same checked host discovery settings,
without importing ambient engine selectors or allowing forwarded values to
change those settings. Both Python bootstraps are isolated from project
module resolution. This does not itself pin engine configuration files;
the installed profile and providerless relay must also agree on the
original store and engine at activation.

The private guest worker launches OpenCode using the normal V2 worker and
requires authenticated `/api/info` on that worker's own endpoint. The exact
native PID in the reply must match the directly launched child. The private
`guest-proof-lease` frame carries endpoint credentials and the version/PID/URL
projection, not an HTTP grant. At runtime, only the original host-held proof
can return the credential-free identity. Every observation rechecks the
original lock, registration, container generation and child; an observed
failure or interrupt is sticky. It does not attest a legacy `AttachedControl`,
whose counted stream is still not independently bound to a native owner.

Guest worker normal exit is acknowledged only after input EOF was observed
with the original native child still alive, and that child then exited cleanly
without force. The host requires an exact wait status for that guest exec and
does not treat a force-kill, nonzero or missing status, or timeout as success.
That check rejects force after the fact: the legacy `server()` context still
can send `SIGKILL` during timeout unwind even with `strict_reap=True`.
This concerns the native owner worker, **not** gateway HTTP or WebSocket
drain. No installed caller uses this proof or its retirement path yet.

## Unserved native no-force monitor

`web_studio_guest_native_retirement.GuestNativeRetirement` is a one-shot
primitive for a future resident supervisor in the **native child's original
direct parent**. It is not called by `guest-proof-lease`, `server()`,
`GuestOwnerProof.retire_worker()` or any launcher path. The current context
is unchanged; a regression test drives its strict-reap timeout and intercepts
the attempted kill, without sending a signal.

The supervisor must retain the original child at spawn, own its distinct
unbuffered native pipes and private stderr backing, consume readiness, and
authenticate the exact native PID before binding the monitor. The monitor
pins that PID with a Linux pidfd and checks original pipe identity. A private
witness for the exact explicit caller/scope must remain current before and
after the one stdin close and around observation/reap. Outer control EOF or
caller loss is not permission to close native stdin. One holder may claim the
child, and its attempt has a deadline capped at five seconds. The witness is
responsible for enforcing that deadline; the monitor does not preempt a
blocking callback. The checks are not atomic with a caller disconnect.

`CLEAN_REAP` requires the original child observed live before the input close,
strict hangup with no pending bytes on its original stdout, and an exact
kernel zero wait status within the budget. It does not prove that native
observed EOF or that the close caused the exit. A real nonzero wait is kept
separately. A missing wait status, interruption, scope loss, unsolicited
output, or timeout cannot become clean completion. The monitor sends no
signal, has no retry or fallback, leaves unresolved handles with the same
supervisor, and does not close stdout or dispose of the pidfd. The latter
are separate supervisory responsibilities, even after a clean reap.

To use this primitive, replace the guest's inner context with an explicit
resident worker state machine; **do not** catch cancellation inside
`server()` or wrap its child, because its `finally` still closes streams and
can force the child. Register partial startup ownership before spawning,
retain that worker and its exact native handles on unconfirmed outcomes,
and distinguish explicit one-shot retirement admission from outer EOF,
interruption or supervisor loss. Never transfer a wait to a process that
is not the child's parent or claim that parent-process death was handled.
The host still needs a durable fence and a separate verified receipt and
reap for the original guest exec, plus real Podman/native compatibility
evidence. The local synthetic process tests establish none of those facts
and grant no authority to sync history or stop a container.

## Unserved resident startup observation

`web_studio_guest_native_startup.GuestNativeStartup` is the adoption seam
for this redesign, not a launcher or a replacement `server()` context. The
resident supervisor must first retain its exact direct `Popen` and stderr
memfd outside any auto-cleanup context. It selects a pinned native binary,
supplies new private configuration and a fresh in-memory password, and uses
the fixed `serve --stdio --port 0` argv and separate unbuffered binary
pipes. The holder checks the original argv, pipes and private, close-on-exec
mode-0600 stderr backing against the child's fd 2. It neither reads nor
publishes stderr. The supervisor still owns partial spawn and its handles
even if this adoption fails.

The holder waits once under one deadline, capped at 30 seconds. It requires
one bounded URL-only JSON line for canonical IPv4 loopback, no surplus or
observed EOF around the probes, anonymous `/api/info` refusal, exact
authenticated 2.4.1 URL and direct-child PID, completed V1 migration status,
and freshly matching native info afterward. The fixed loopback requests have
bounded responses and do not follow redirects. Readiness and absence use
kernel `WNOWAIT`, not `Popen.poll()` or a consuming wait. A timeout,
interruption, caller loss or refusal leaves the original handles and any
kernel exit status with the supervisor. There is no implicit EOF, force,
second startup or substitute owner.

One explicit same-thread handoff rechecks the original startup scope and
quiet pipe, then transfers further process I/O to `GuestNativeRetirement`.
It does not itself authorize or send EOF. The original supervisor retains
both holders and the private stderr backing; the retirement monitor needs
its own independently checked scope. Positive startup is only an
observation of this native process, not authority to start the Gateway,
sync history, stop, or substitute for durable ownership. The separate
Build permissions plugin readiness check remains required wherever the
owning profile requires it. This seam does not implement a resident worker
command, verified spawn handoff, or parent-death recovery.

An isolated loopback-only run used the exact SHA-pinned native 2.4.1 ELF
and a fresh synthetic store. It verified the ready line, native identity
and completed migration status, then matched an explicit EOF handoff to
the original child's clean kernel reap. It did not import a V1 database,
exercise Build plugin readiness or start the launcher, Gateway or Podman.

## Unserved resident retirement admission

`web_studio_guest_native_control.ResidentNativeControl` joins the already
ready original startup to its one no-force retirement monitor in the same
direct parent. The supervisor retains both holders, the child, its
original private stderr backing, and distinct private control and receipt
pipes. The controller neither disposes of these handles nor spawns
anything. Only the admitted monitor can close native stdin.

One bounded attempt accepts a fixed `OGN\x01R` record plus a fresh private
16-byte seal. `OGN\x01C` with the same seal cancels instead. The seal
correlates these records with this attempt, but cannot authorize native
EOF. A separate bounded witness must return the exact retirement scope for
the original identity, before handoff and throughout monitoring. A ready
record or the Gateway's read-only post-drain observation is not that
witness. Both caller pipe ends must remain live: even a complete RETIRE
record observed with caller EOF is refused. Malformed, late or duplicate
records never get another attempt. Observed loss or surplus during
retirement prevents confirmation, but cannot undo an EOF already sent
under valid admission.

Only a locally verified clean native reap can produce `OGN\x01Z` plus
the same seal, in one bounded pipe write. A completed write is
**unacknowledged**, not verified delivery. Scope loss or write failure can
leave positive local reap evidence with no confirmed receipt. No option
replays the write or turns a nonzero or missing native status into a
receipt. The supervisor must retain the exact state on an unconfirmed
outcome rather than return through ordinary owner shutdown.

## Private resident entry, not an executable

`web_studio_guest_native_entry.ResidentGuestEntry` joins startup and the
one-shot no-force controller for the same retained direct child. It takes
the child's existing private stderr backing and original outer unbuffered,
close-on-exec pipe ends. It does not spawn or adopt through `server()`.
After original startup proof it writes one bounded private JSON line with
protocol `oc-box.studio-guest-resident/1`, the matching seal, and the
verified native endpoint/identity. The endpoint password stays on that
private pipe. The line fits in one atomic nonblocking write and is not a
delivery acknowledgement. That discriminator is separate from the
force-capable `guest-proof-lease` protocol.

The supervisor explicitly calls the later bounded retirement step; the
entry does not start the five-second retirement admission budget while a
client uses the owner. It reuses the same pipes and independent
retirement witness. Parent EOF, a broken receipt pipe, failed readiness
or cancellation supplies no additional native close, signal, reap or
retry. Even a clean result does not implicitly close the outer output or
exit the resident process. A no-force operation already admitted before
observed loss cannot be undone. The direct-parent supervisor must retain
the entry and original handles, including on refusal; neither partial
spawn custody nor supervisor-process death is solved here.

## Unserved host custody

`web_studio_guest_native_host.ResidentExecCustody` takes exclusive I/O
and wait custody of an already retained direct host exec and its
original private pipes. It requires the held durable arm and an
independent original-scope witness. It pins the exec with an
identity-checked Linux pidfd and reads one bounded resident readiness
line and matching seal. It watches liveness with `WNOWAIT`, not
`Popen.poll()` or the legacy owner proof. The native PID in the record is
not the host exec PID. The host scope must be established separately
and must not poll or reap the process.

The original durable producer must then bind the exact resulting
identity and publish its in-memory pending retirement ticket. The
reader refuses a legacy active proof at readiness and refuses any
retirement without the exact ticket **and** independent authorization.
It sends one bounded request on the original control pipe and requires
the exact sealed receipt, no surplus, and strict EOF from explicit
supervisor finalization before consuming a single clean kernel wait.
Only that original proof can record the durable receipt; even this
record does not clear the fence or authorize history sync or container
stop. Any failure retains the original handles and uncertainty without
signals, additional EOF, replays or fallback.

## Unserved resident owner producer

`web_studio_guest_resident_producer.ResidentOwnerProducer` can prepare an
already-running, prospective guest owner under the original lifecycle
flock. It preserves the `GuestOwnerProof` engine environment, original
full container ID and exact `StartedAt`. The producer requires the strict
passive startup and mount profile on that same inspection, not the
legacy attach-only exception. A runtime safeguard or an existing
controller remains a refusal.

A trusted, independently verified `ResidentCarrier` is required before
arming. It receives a typed plan for the original runtime, not caller
argv or embedded source. The producer durably arms the run, rechecks
the original scope and stop baseline under short admission, and
permits one spawn registration. Once supplied, the exact host exec is
retained even if the carrier loses confirmation. Its unbuffered pipes
and distinct readiness record go to `ResidentExecCustody`; only the
verified identity can bind the original durable holder. No exec is
placed in the legacy owner's child slot, and the claimed proof cannot
use its legacy worker, seal or retirement path.

No launcher supplies a verified carrier. The old isolated
`python -I -S -B -c` assembly enters the force-capable `guest-proof-lease`
worker and is not a resident carrier.

The private `web_studio_guest_resident_carrier` builder prepares a fixed
isolated loader on the original foreground lock/thread. It reads a
bounded set of no-follow owned host package files and verifies the
assembled payload against its reviewed SHA-256. It carries the existing
resident startup, control, and retirement modules, only the loopback
wire helpers needed from pairing, and the native version constant
instead of the old worker. Modules load in memory; no APP or source
directory is mounted or installed in the workspace.

The candidate command names the exact passive container ID and original
workdir, and leaves the captured engine environment on the host. The
guest gets only the fixed `env -i` PATH and isolated interpreter, not
host selectors. Preparation checks the same original run before and
after reading the payload and refuses a different foreground thread.
This keeps the existing engine envelope bound to the candidate; it is
not additional attestation of the engine executable or store. A future
executor and workers must retain and explicitly carry the verified
engine binding, not reconstruct it from ambient environment or assume
they inherited admission context.

### Private host authority on the original pipes

The fixed payload now carries `GuestAuthority`. The host custody holder
sends bootstrap on its exclusively held pipes only under the original
durable arm. The guest must request a fresh startup grant before spawn
and at each native startup checkpoint. For every grant the host rechecks
the foreground process/thread, original lock, passive container ID and
start time on its captured engine envelope, stop baseline, durable phase,
and live direct exec without a consuming wait. Neither bootstrap nor a
ready record is proof of those checks.

The later retirement request still requires the exact durable ticket and
separate caller authorization for the verified native identity. The
guest's retirement checkpoints use that later authority, including
during handoff from the startup holder; they cannot reuse a startup
grant. Each bounded query/reply carries the phase, the same private
per-exec seal, and the next strictly increasing sequence across both
phases. Wrong, surplus, or replayed records fail closed. Receipt, strict
EOF and exact kernel reap are separate historical evidence; they never
grant authority. Loss leaves the original handles and fence retained, and
cannot undo a native EOF already sent under a valid grant. As with the
original holder, checks do not exclude an external state change between
a grant and its use.

### Admitted isolated supervisor, no installed activation

The pinned loader now enters `web_studio_guest_resident_supervisor`,
which waits for the private startup exchange before preparing a child.
The supervisor accepts only the reviewed
Linux x64 OpenCode 2.4.1 ELF at the fixed runtime entry or at its exact
npm target. It opens the target without following arbitrary links,
checks the source identity and expected SHA-256, and launches the bytes
from a read-only, sealed memfd with the fixed native argv. The native
child cannot inherit the outer control streams. It gets an unbuffered
stdin and stdout and private in-memory stderr.

The supervisor checks for managed system config and refuses it rather
than overriding it. It creates fresh owner-only config, data, cache,
state, home, temp and work directories inside the container, checks their
open identities against the named paths before spawn, and enters the
work directory by descriptor. The native child receives an explicit
environment with fixed restrictions and a fresh password, not copied
workspace settings, host selectors or credentials. This is the isolated
profile: it does not open the live workspace's database, authorize its
plugins or use the mounted project as the native working directory.
The directory checks do not claim protection against subsequent
same-user tampering. Scratch is not automatically removed by this
unserved supervisor.

A fresh host grant is required just before spawn. The supervisor marks
the attempt first, retains the exact child before calling
`GuestAuthority.adopt`, and spends the retirement budget only on a
readable explicit control request. Once spawn has been attempted, caller
loss, interruption, a spawn exception, or an unconfirmed retirement
enters a hold state, with no native EOF, signal, reap or replacement
added by that state. It exits
zero only after the existing controller has observed a clean local
reap and written the receipt; the host still verifies receipt, strict
EOF and its own exact reap independently.

The candidate is deliberately not a `ResidentCarrier` accepted by the
producer. Installed activation still requires a verified Podman
`exec -i` attachment contract: the exclusive streams must reach this
supervisor, and losing the host peer must not signal or dispose of it
or the retained child. No route, launcher, history, sync or stop is
enabled here.

### Focused stock ELF evidence

`tests/smoke_web_studio_guest_stock_supervisor.py --opencode /path/to/retained/opencode`
checks only the reviewed Linux x64 2.4.1 digest. Run it in a disposable
user/network namespace with only `lo` up and mount-namespace support.
The fixture substitutes the passive inspect and the local exec hop.
Private binds supply the fixed `/opt` binary path and a fresh `/tmp` to
that exec alone; the reviewed loader, real native wire, original
foreground fence, sequenced authority and host custody are unchanged.

The local probe passed: the authenticated PID was the original direct
child, `/proc` identified the sealed executable, and the child opened
its freshly created profile and private `oc-box-v2.db`. The fixture
submitted no provider or tool work, and only loopback was available.
The original host custody observed the sealed
receipt, strict EOF and its own exact zero reap and recorded `RECEIPT`
in the durable holder. This is stock-native evidence on the local
kernel, not acceptance of the intended Podman rootfs, installed exec
attachment, peer loss, or a workspace with pre-existing history.

### Unserved prepared-workspace handoff

`ResidentOwnerProducer.prepare_workspace()` holds a read-only selection
for the **same** locked container ID/start generation and captured
local engine. It rechecks the passive inspect's exact two writable mounts
and positively verifies the original private named home volume on that
engine, including its workspace label, creation identity and one engine
mount. It keeps original no-follow descriptors to the project, home and
selected artifacts. A prepared request or refusal cannot switch that
producer to the fresh-store carrier. This step does not arm a run,
launch an exec or open a SQLite connection.

The selection derives cwd and home from the original registrations. It
binds the normal `.config`, `.local/share`, `.local/state`, and `.cache`
roots, the bytes of `.config/opencode/oc-box-profile.json`, and the
existing `.local/share/opencode/oc-box-v2.db`. It retains a present WAL
and SHM as a pair, refuses a partial pair or rollback journal, and
rechecks bounded companion-tree metadata without reading blobs, logs or
credentials. Foreign owners, links and nested mounts into the store
refuse, as do an observed native service registration and changed
artifacts. This verifies identity, not SQLite integrity or absence of
pending native work.

The separate guest adopter requires the original authority pipes, the same
artifact identities and a fresh startup grant. It verifies two distinct
local mount boundaries and refuses competing processes in the private
PID namespace. A project under the guest home is allowed only at its
own mount, outside the home’s config, state, data and cache roots. The
adopter produces only the pinned cwd descriptor and the fixed workspace
path selectors, with no `OPENCODE_TEST_HOME`, inherited environment,
database copy, or fresh-store fallback. The focused checks cover file
identity and refusal with synthetic inspect and modeled guest mount and
process observations; they do not establish native or Podman acceptance.

### Unserved prepared supervisor

`web_studio_guest_prepared_supervisor.run` is the fixed guest half for
the prepared scope. It requires the original startup exchanges, uses the
existing sealed stock executable and the exact adopter, enters the project
by its pinned cwd descriptor, and retains the original native child and
its unbuffered pipes before observing readiness. Its fixed restrictive
environment selects the prepared profile and store without passing through
host settings, provider credentials or the fresh-store overrides.

The final native stdout checkpoint checks the authenticated direct child
without consuming another byte. It reopens and compares the original
mounts, cwd, home, profile, database and companion metadata, verifies the
child's kernel cwd, root and executable, and requires that the exact main
database, WAL and SHM are open on its own FDs. For a previously absent
pair, the two distinct same-mount sidecars must now be present and held
by that child; otherwise the original pair must still match. No other
change in the observed profile/store evidence is accepted. These are
bounded identity and metadata observations, not proof against transient
external mutation or a syscall audit of creation. Refusal after spawn
retains the original child and pins and emits no readiness; it neither
rolls back native effects nor adds EOF, signals, a reap or a replacement.

### Unserved fixed prepared carrier

`ResidentOwnerProducer.start_prepared()` pins the prepared scope on the
original foreground owner, refuses known pending work, and durably arms
before one fixed immutable-ID exec on the captured engine. It does not
accept caller-supplied argv, sources, environment, or witness callbacks.
The isolated prepared payload has its own source digest and readiness
discriminator. On the original custody pipes, the first grant permits
requesting one bounded, typed scope record. It contains only the original
run, seal, guest selectors and artifact identities; no host source paths, engine
settings or credentials. The subsequent native-spawn grant independently
reproves the prepared source, the original runtime, and the durable arm
under short admission. Neither a scope record nor a guest request grants
native spawn by itself. After that grant, startup continues on the same
store and locked engine; the host checks the same narrow sidecar transition
in addition to the prepared supervisor's exact-child proof before binding
readiness. There is no fresh-store fallback.

The bounded preflight reads only the held SQLite artifacts. For a populated
WAL it checks the checksum chain and commit boundary against both wal-index
headers and the applicable SHM page map. It materializes that complete
logical view only in memory and runs SQLite integrity and the audited
stock 2.4.1 work-layout checks there. It never gives SQLite the source paths
or descriptors, uses `immutable=1`, or accepts a stale, uncommitted or
unsupported WAL as an empty store. It refuses pending automations, jobs,
queued input and execution claims, video/machine state, and an observed
legacy database that could trigger V1 migration. Source identities are
rechecked. This is a bounded pre-execution observation, not an all-holder
fence, a way to override an outside writer, or proof against changes
between the observation and the native open. The focused SQLite check
accepted a quiet committed WAL and refused when a claim existed only
in the WAL; it confirmed that neither check altered the source files.

There is **no installed caller**. Installation still requires real
Podman `exec -i` scope/framing, exact engine/mount and passive process
acceptance, and peer-loss evidence that the carrier and native child remain
held without a forced exit. The original owner must retain the producer,
lock and descriptors on unconfirmed outcomes instead of entering ordinary
unwind. Installed adoption must also preserve normal owning preparation
and managed/project policy (including Build plugin readiness); any
permitted credentials stay on their existing private owning path, not
launcher argv, the authority wire or refresh-on-attach. Gateway holders
and retirement/drain authorization remain independent.

The existing isolated fresh-store loader remains unchanged and cannot
adopt a prepared workspace. This slice does not start against a real
workspace or establish Podman acceptance.

## Before any route is enabled

- Bind the original listener, the native proof and the single-use cookie
  verifier to the same owning gateway; recheck the exact run before any
  sensitive native request or delivery.
- Register every accepted stream, worker and managed relay before it can
  dispatch. On close, revoke new work, wake and retire the original tracked
  workers, and require an affirmative drain result before history sync or
  releasing the owner. An empty child set, a timeout or the stop marker alone
  does not prove shutdown. Do not make this seam an implicit fallback.
- Attach-only launch still needs a separately reviewed generation proof on its
  original counted stream and must not restart if that owner disappears. Do
  not treat the same-UID peer, URL or copied connection fields as proof.
- The running-container and lock checks cannot exclude malicious same-user
  manipulation or external Podman changes between observations. The first
  supported profile also needs a real installed Podman run: the local smoke
  proves the unmodified ELF readiness, not that every packaged CLI entrypoint
  execs the ELF in place or that the default gateway drains.

`web_studio_guest_binding.bind_unserved` joins the exact owning proof to the
actual Gateway reservation, with the original owner connection and pinned
container selection. It is scoped to a one-shot, non-listening probe; it
does not mint a cookie, register a browser grant, or expose a protected API.
Two reservations cannot both claim the same original owner generation,
including after the first reservation is retired.

The [private managed Gateway](web-studio-managed-gateway.md) additionally
exercises the original owning handoff on a controlled live listener, with
no Studio routes and no owner-shutdown caller.

`tests/smoke_web_studio_guest_owner.py` uses the exact unmodified 2.4.1 ELF
with a synthetic project and substituted Podman inspect/exec. It tests the
original native child, the unserved listener binding, revocation on a real
stop token change, and EOF/reap.
It serves no guest routes, performs no inference and does not establish host
acceptance.

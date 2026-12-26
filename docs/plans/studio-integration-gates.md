# Studio integration gates

> **Dated:** these gates predate the live Studio. The installed Studio path and
> the private managed Gateway mentioned here have been removed; `oc-box web`
> now serves the [live 3-pane Studio](../web-studio.md). The registry reader
> and full-uninstall sections still describe current limits.

The approved Studio layout and the chat behavior are not the outstanding
design questions. The remaining gates concern who can authorize a browser
request, what must have stopped before the launcher releases a workspace,
and what data the host is allowed to remove.

The [stock runtime contract plan](studio-stock-contracts.md) separates
single-attachment terminal continuity from native retirement and records
the outstanding native mutation and archive guarantees.

## One-use Studio: bind the existing gateway, do not add a new login

The native pairing cookie authenticates a browser to OpenCode. It does not
identify which host gateway reserved the original socket or which launcher
holds the workspace. The owner, listener and native cookie proofs now have
separate sources of evidence. A first-party adapter must join them for the
same lease, without changing how the native link or native UI works.

The owning launcher can pass its original owner directly. An attach-only
client cannot reconstruct that proof from a same-user connection, a copied
URL, or the native PID alone. Support attach-only Studio only after a
reviewed generation-bound exchange on the original counted stream. Never
redial, start another owner, or unlock credentials on an attach failure.

Revocation and drain are separate. To turn on routes, account for all
accepted sockets and relay processes from before dispatch through verified
retirement, including persistent native WebSockets. A socket being closed,
or a client count reaching zero, does not establish that in-container work
has stopped. For ordinary traffic, a finite metadata reader cannot
stand in for a duplex native WebSocket relay. The missing evidence is an
acknowledged native-side retirement on cancellation, followed by strict
EOF and exact process reap, even when an upgraded stream is idle or
backpressured. Privately tracking host workers alone is not that evidence.
The framed duplex worker and host verifier have local pipe/TCP evidence and
a reported source-specific OGD v3 rootless `podman exec -i` gate. The
[private managed Gateway](web-studio-managed-gateway.md) now uses the exact
original owner and listener, charges accepted workers before dispatch, and
rechecks the original lease after verified transport drain. This is raw
native transport only, exercised with synthetic fixtures; the transport gate
does not establish this composition's live acceptance or permit owner/stop
integration. No transport receipt authorizes or accounts for a native
application job.

A Studio grant must not outlive native cookie authority. Recheck the
current browser cookie for every bounded protected exchange and fence an
observed loss. A missing cookie retires the page; that does not prove
server-side invalidation of an earlier copied cookie, or cancellation of a
write that the native server already admitted. Require measured native
behavior for any stronger logout claim. Never turn a browser cookie into
a host capability or add a replacement plaintext sign-in.

The guest selection registry now binds page generations to the original
guest grant and a registered use with fresh native authentication. A new
selection invalidates that page's old view before verification, and a
late response cannot revive it. The caller must still verify membership
on the held native workspace and retire every admitted helper.
The unserved guest Send seam consumes that request's native-cookie
authorization, checks the exact selected generation, and uses the
existing workspace/session preflight and native queue-acknowledgment
schema through the registered OGD tunnel. It never uses host Basic auth
or retries a possible POST. Its current tests cover exact private wire
bytes and refusal/acknowledgment handling without enabling any route.
The read seam uses the existing bounded project/catalog and transcript
projections, checks the exact native PID and workspace, and repeats the
live selection check after retiring its transport. It is not a general
native JSON proxy.
The disconnected guest-read smoke checks the original grant,
workspace catalog, selected generation and retained message against the
pinned OpenCode 2.4.1 executable. It uses real loopback sockets and
worker pipes, with synthetic outer inspect and exec. It serves no HTTP
routes and does not establish installed, browser or Podman acceptance.
The disconnected smoke also verifies cookie-only authentication over
counted OGD v3 relays. Each attempt observes the exact anonymous
refusal and authenticated native identity, retires both execs, and
refuses a bad cookie before dispatching its catalog read. This does
not validate actual Podman cancellation on the installed path.

The separate first-party browser entry requires an explicit confirmation
after native pairing. It keeps both guest bearers in document memory,
uses fixed catalog, selection, transcript and Send requests, and
discards the bearers on page exit. An intercepted Chromium fixture
checks the actual front end, including a confirmed queue reply and a
same-conversation refresh. Its HTTP replies are synthetic. The separate
[private guest composition](web-studio-managed-gateway.md#private-studio-fixture-profile)
joins the routes, native-cookie proof and exact retirement on the same
accepted socket in the local Chromium/OpenCode fixture, including a lost
Send receipt. This does not open production routes or settle the installed
and external-host compatibility gates. In particular, verify alternate
browser connection reuse, owner/stop behavior and idle or backpressured
retirement on the exact candidate before enabling this profile.

## Named HTTPS: the stop fence must cover every supported writer

A stop requested from another terminal must be an intent for this exact
owner. The owner must revoke its browser admission and confirm worker
drain before history synchronization and stopping the same container.
Neither a lost control socket nor PID reuse proves completion. The
separately tested fence is durable across launcher loss, but the ordinary
older launchers can still recognize the same workspace and ignore it.
A fresh-registration-only model needs an enforced compatibility boundary,
not a rule that treats a missing fence as an ordinary workspace. Backup,
reset, sync and purge must honor the same lifetime rules.

The unserved `studio_registry.select` reader is the first part of this
boundary. It accepts exactly one absolute, no-symlink project path or raw
32-hex ID. Both forms require the same `.oc-box-id` value `studio-v1:<id>`
and the private host record `studio-workspaces/<id>/registration.json`
under the selected state root. The record's only version is integer `1`
and its only role is `studio` (not a browser authentication role). The
record also contains the exact ID, canonical project path and Linux VFS
identity. A recorded persistent filesystem identity cannot fall back to
device/inode alone.

The reader refuses missing, unsafe, ambiguous, or observably changing
state. It checks overlap in both directions against protected application,
credential and state paths, and against paths recorded in either active
namespace, including stale entries. It also refuses active legacy ID
collisions and matching peer directory identities. A malformed record or
an over-capacity scan is not evidence that no overlap exists. Legacy
records are used only to exclude conflicts; retired history is not used for
selection.

An offline audit extracted each exact published source revision
(`7c2efb754c567916731a168443be35b2a9efadf4` and
`df2d003053f26977bf43310fbc4918ca4ca76396`) and ran its own CLI entrypoint
against synthetic records. Each refused 44 invocations: selected status,
start, web, reset, stop, sync, terminal, repair, purge, credentials,
preferences, share, attach and portable backup with `--project`, raw
`--workspace` ID and prefixed `--workspace` token; plus explicit and implicit
start from the project directory. `list` omitted the Studio record, and
ordinary legacy project and raw-ID lookups succeeded as controls. The audit
stubbed preflights (including TTY and backup host/dependency checks), native
version detection, update and logging. Engine commands, workspace creation
and lifecycle locks were forbidden. The old commands may run their usual
preflights before selection; this was not live host acceptance.

No launcher entrypoint uses this reader. The snapshot does not reserve a
project, authorize a mount, discover all bind-mount aliases or prove
exclusion after the check. Older launchers still see an unmarked parent or
child, or a project whose Studio marker has vanished, as unregistered.
Creation must still prove a fresh project/ID and publish the marker and
record safely; integration must recheck under lifetime guards and preserve
the compatibility fence through retirement and interrupted operations.

Enrollment also needs a trusted browser entry and a separate local
approval before atomically comparing and replacing the exact encrypted
account store. The final reply gate only makes a proof eligible for review.
The [unserved host commit](web-enrollment-stage.md#unserved-foreground-host-commit)
requires that proof, foreground terminal confirmation and an independently
held exclusive scope. Its synthetic tests do not supply a production scope
producer, enrollment route or host acceptance. Select and
independently review the exact authentication artifacts, dependencies,
licenses and applicable IPR before deployment or distribution. Native
workspace/provider vault credentials stay on the host; named browser
credentials give no host-management authority.

## Full uninstall: prove that deletion cannot target a replacement

The mounted-rootfs and same-device alias controls show that the diagnostic
can recognize known examples in a pinned disposable store. They do not
prove that every consumer and mount is visible in an ordinary per-user
Podman store. Nor do launcher locks stop another Podman process from
replacing a volume after a check. A name-based `volume rm` is not an
identity-conditional operation.

Admit only a store profile that can enforce exclusion through the final
native mutation and independent postcheck. Require exact reviewed scope,
durable records for uncertain results, and a separate typed confirmation.
Refuse the whole operation on ambiguity, rather than doing a narrower
deletion. Never access or remove host OpenCode history, project files or
markers, or external backups. Launcher-only uninstall is a separate path
with its own acceptance.

## Browser manager and runtime safeguard

See the [functional browser manager plan](studio-browser-manager.md) for the
future work that connects all seven tabs before enabling named sign-in. It
does not change what the currently released manager can do.

Provide live Status and Sessions only for the authorized workspace.
Page-local Settings are not saved host policy. Host-wide Terminals, Logs,
Storage and Backup need separately authorized operations; guidance is not
an implementation of them.

The guarded-owner same-version lifecycle and a real forward upgrade are
separate acceptance cases. The forward case must use the original
container/volume, verify actual authenticated readiness and retained
history, and confirm owner and container shutdown. It must not introduce
automatic downgrade or cold fallback. Final branch and non-publishing CI
checks must use the exact combined candidates and do not authorize release
publication.

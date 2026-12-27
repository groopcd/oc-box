# Same-tab Studio manager binding: offline Phase 1 probe

> **Removed:** the installed Studio path was deleted. This page is kept as a
> design record; some of the files and commands it names are gone. The
> `web_manager_*` pairing modules it describes remain and `oc-box web` uses
> them; "unserved" and "no routes" below describe the time of writing.

`tests/test_web_manager_tab_binding.py` is a test-only state machine. It
models a manager-first use of one link in an existing tab, then one exact
native redemption in that tab's iframe. It opens no sockets, drives no
browser, and issues no usable credential or grant. It does not change ordinary
native pairing, the launcher, the iframe assets, or any route.

## What must be trusted

The host must allocate and hold two genuinely fresh, distinct loopback
hostnames/origins for the launch. The fixture models that as an original
private allocation of both listeners, exact owner, workspace and generation,
rechecked by identity. Neither a page claiming freshness nor a request
arriving with the expected `Origin`, `Host`, or fetch metadata establishes
that allocation. Different ports on one hostname are not a native cookie
delivery boundary. For this model, before pairing the allocated origins
can serve only the trusted bootstrap documents, with no prior service worker
or untrusted same-origin code. The key must not be callable through an opener,
an exposed JS object, or a general message signing handler. The probe does not
establish these preconditions in any real browser or against an observer with
access to the browser or host process.

## Modeled exchange

1. The single visible link lands at the manager bootstrap, with a one-use
   invitation in its fragment. The top document creates a random HMAC key
   in document memory. The initial same-origin submission spends the
   invitation and registers the key with the trusted host in one transition,
   before any native code loads. The raw invitation and key do not go to the
   iframe. The HMAC key is shared only with the trusted host, not kept in
   cookies, URLs, browser storage, or a second profile.
2. The host gives the manager a fresh slot for this launch. In the selected
   iframe, the pre-native bootstrap generates its own independent secret and
   returns a slot-bound commitment. The parent matches the exact expected
   origin, selected frame source, outstanding slot, and stage, then uses its
   key to authenticate that commitment to the host. A `WindowProxy` can
   survive navigation; its identity is not the frame proof. The host pins
   this commitment and issues a copyable, single-use binding scoped to
   the original allocation and the exact reserved native pair.
3. Bootstrap messages carry only the public slot, commitment, or binding,
   targeted to the exact expected origin and window. The pre-native
   document opens the commitment in the native-origin exchange. The binding
   alone is insufficient. Only the matching opening
   admits a single upstream redemption of the exact native code. In the
   proposed composition, the code is held by the host; it is not the
   browser's launch invitation and must not be redeemable around this
   exchange. The reserved upstream response must be associated with that
   in-flight attempt and returned on the **same frame submission**, not
   detached into a new tab, taken from another pairing, or manufactured by
   the manager. The ordinary native app and native authentication rules must
   stay unchanged. `confirmed` in the fixture is a synthetic private
   observation, not a way to prove a real response, a stored cookie, frame
   liveness, or continuing authentication.
4. The host then conducts an independent local review of this exact
   exchange. Only after approval does the same manager document's MAC
   over a fresh final challenge and binding yield an in-process test
   receipt. Denial, uncertainty, observed allocation loss or expiry fences
   further use without retrying or undoing native pairing. This says nothing
   about revoking native cookies or stopping native work. No manager panel
   operation or iframe navigation is modeled after pairing.

The state machine rejects a copied binding presented from another tab, wrong
origin or new frame document behind the same window, including after host
approval. It rejects replay and unrelated or unconfirmed native outcomes.
Headers and frame messages help with routing; they are not possession
evidence. A redirect, native cookie, ticket, or local approval by itself is
also insufficient. This model assumes request and key confidentiality: a
party capturing the actual opening or a complete valid proof before
consumption can race it. A separate negative test submits a captured proof
first; the replay of the original request is then refused. Serialization is
a fixture assumption; a real adapter would need to make consumption atomic.

## Negative boundary and remaining gate

The initial, unused invitation **is** a bearer. The executable negative case
opens a copy first in another tab: it registers that document's own key, and
the exact same review and native result can follow. The intended tab cannot
take over, and the host cannot distinguish the two prior to that first
submission. The model binds continuity to the first successful redeeming
document; it does not attest a preselected physical tab. If Phase 1 requires
that stronger property even for a copied unused link, the current user
constraints provide no independent initial proof. Local approval performed
later cannot supply it.

This design also cannot wrap an already-used stock pairing URL and
retroactively infer the first document. It would require explicit review of a
different first hop and a private adapter that gates the exact upstream
redemption, passes the native response to the matched frame with unchanged
native authority checks, and never exposes manager routes or credentials to
that frame. If those boundaries cannot be demonstrated in ordinary
Brave and Firefox, keep privileged routes off. The prior same-tab
fixture's native draft result does not verify this exchange. Cookie delivery,
redirects, service workers, WebSockets, lifetime and review races, unchanged
iframe/draft behavior, and original owner checks remain separate gates.

Run the stdlib-only probe, without sockets or browser binaries:

```sh
PYTHONPATH=src python3 -B -m unittest discover -s tests -p test_web_manager_tab_binding.py -v
```

## Stock native transport probe (lab only)

`tests/smoke_web_manager_tab_transport.py` extends the stock 2.4.1 draft
fixture from `1447205`. On the `2784972` base, lab Chromium
157.0.8103.78 used one manager-first fragment link on fresh sibling
`.localhost` names. The first iframe document was a small, same-origin
pairing helper. The lab held the exchange unanswered to check refusal,
then sent a synthetic permit to the matched frame. That document submitted
a normal form on its own origin; the lab adapter required the exact native
`Host` and HTTP `Origin` and carried those unchanged on a private GET to the
original literal-loopback native service. It did not forward browser
credentials or attach controller Basic auth to redemption. Basic was used
only for private stock code issuance. Neither the upstream code nor Basic
was sent to the browser.

The adapter checked the reserved redemption with the existing raw response
and cookie parsers and returned its response bytes unchanged on the original
form submission. The same iframe followed stock `302 Location: /`, sent the
exact host-only `HttpOnly; SameSite=Lax` native cookie on that GET, and
authenticated to `/api/info` on the original native PID. The manager got no
native cookie, the two documents could not read one another's DOM, and
native `/api/info` refused the sibling HTTP Origin even with the native
cookie. An unanswered form, reuse of the lab form ticket, reuse of the actual
native code, and reuse of the initial invitation refused without a new
cookie or redirect. There was one tracked lab tab and one redeemed frame; the
frame navigated to the stock session before typing, then panel toggles left
its native document and unsent draft unchanged. No transcript, inbox, or
activity change was observed.

The fixture needs a **pairing-only adapter** to return those bytes to the
frame; there were no manager or host-operation routes on the native-facing
origin and no Gateway or native asset changes. The stock code redemption is
not the adapter's admission check: in a separate raw control, a different
unused stock code returned `302` and a cookie even with the manager HTTP
Origin. Keep the reserved code behind the adapter and do not infer framing
or browser authority from the native redemption. If fitting a reviewed
adapter to the original listener/owner cannot preserve the existing
Gateway and native checks, do not enable management.

The lab button and ticket are only test synchronization and a synthetic
permit. They do not prove document possession or independent local approval.
The unused launch invitation is still a first-use bearer, independently of
this transport result. There is no installed-browser or host acceptance:
the real pre-native possession exchange and original listener/owner
liveness, exact foreground approval and denial, per-use revocation, actual
WebSockets, and ordinary Brave and Firefox behavior with no profile changes
remain gates. The fixture used a disposable lab Chromium profile and
synthetic state only; it did not inspect or configure a user browser.

```sh
PYTHONPATH=src python3 -B tests/smoke_web_manager_tab_transport.py \
  --chromium /path/to/lab-chromium --opencode /path/to/opencode-2.4.1
```

### Real document possession in the lab

The follow-up to `e73f7f4` replaces the synthetic bearer permit in that
fixture. In unchanged lab Chromium 157 flags, the manager document generates
a 256-bit seed with WebCrypto, enrolls it once with the private fixture when
spending the invitation, and signs a fresh host slot and the matched frame
commitment with a non-extractable HMAC-SHA-256 `CryptoKey`. The pre-native
document independently generates a 256-bit opening with WebCrypto and sends
only its slot-bound SHA-256 commitment to the manager. The origin/source
checks and messages carry no key or opening. The opening is submitted only
to the native-facing fixture in its same-origin form, with the copyable
binding issued after the HMAC verifies. The buttons hold test phases; they
are not host approval. The lab tests key use, not guaranteed memory erasure.

The browser fixture and offline tests share the stdlib pre-native state
machine. Its private allocation pins the two actual loopback listener
objects and the original synthetic workspace owner and generation. It
rechecks the original listening socket identities, literal local endpoint,
and live native child before admitting the unique attempt and again before
releasing the exact stock reply. No browser assertion supplies freshness.
These are bounded observations, not an atomic fence against external
lifecycle changes.

Two fresh launches reused the one tracked lab page. The good launch refused
an unanswered form, an unauthenticated challenge response, an exact replay
of the valid WebCrypto challenge, and a copied binding with a different
opening before native pairing. The original frame then redeemed exactly
once, with the unchanged native 2.4.1 cookie and redirect, and retained its
unsent draft. In the second launch the fixture reloaded the pinned pre-native
frame without replacing its WindowProxy. The new document submitted the
exact binding but could not open the original commitment. The adapter refused
before an upstream attempt or any cookie issuance. No user's browser,
profile, configuration or debugging connection was used.

An unused invitation **still binds on first use**; this does not attest a
preselected physical tab or tolerate capture of an unused full proof. The
offline local-approval and denial tests remain separate; this browser probe
issues no manager grant and has no foreground approval route. Production
adapter and owner-lease integration, policy for approval and revocation,
ordinary Brave/Firefox acceptance, WebSockets and external-host validation
remain separate gates.

### Retained Playwright Firefox artifact (lab only)

`tests/smoke_web_manager_tab_firefox.py` runs the same fixture with a separate
Playwright page/frame observer; it does not replace the Chromium CDP proof.
The retained Playwright Firefox 159.0 artifact (revision 1572, driven by
Playwright 1.65.2) passed with digest-pinned stock OpenCode 2.4.1 and a fresh
synthetic service. The browser ran headless in a disposable, loopback-only
network namespace with a separate temporary home/profile. No resolver mapping,
proxy, browser preference, trust override, or user profile was supplied.

- Random sibling `.localhost` names resolved to the fixture listeners through
  the browser. The form reached the adapter with the exact native `Host` and
  HTTP `Origin`. The unchanged stock `302` and host-only native cookie reached
  its iframe; the original iframe sent that cookie on `GET /` and authenticated
  against the original native PID. The manager got no cookie and could not read
  the iframe DOM. The cookie-authenticated native `/api/info` refused the
  sibling Origin in a separate raw check. The raw stock code-redemption control
  still returned `302` and a cookie with that sibling Origin, so it is not the
  adapter's Origin gate.
- Real WebCrypto in the manager and original pre-native document completed
  the challenge once. The fixture refused a copied binding with a different
  opening, an exact challenge replay, and a replacement document behind the
  same `WindowProxy`, with no native attempt for the replacement.
- Browser text input reached the stock native composer. Both panel toggles
  left the document and its unsent draft unchanged. Exported transcript,
  inbox and active-session snapshots matched before and after the probe.

This is **not ordinary Firefox acceptance**. The retained automation build
ships its own AutoConfig, including overrides for cookie partitioning/CHIPS
and cross-process iframe isolation. Those defaults were not changed and cannot
establish stock Firefox cookie delivery or process-isolation behavior. No
ordinary Firefox or Brave binary/profile, live user session, WebSocket, real
local approval, production adapter, or external host was tested. Privileged
manager routes remain off.

With the matching Playwright Python package pre-cached, run inside a disposable
network namespace with only `lo` up:

```sh
PYTHONPATH=src uv run --offline --no-project --with playwright==1.65.2 python -B \
  tests/smoke_web_manager_tab_firefox.py \
  --firefox /path/to/retained/firefox --opencode /path/to/opencode-2.4.1
```

### Related lab fixtures (lab only)

`tests/smoke_web_manager_terminal_window.py` exercises the integrated terminal
panel and pop-out window with a synthetic transport. The fixture opens no
manager or native routes:

```sh
PYTHONPATH=src python3 -B tests/smoke_web_manager_terminal_window.py \
  --chromium /path/to/real/chrome
```

`tests/smoke_web_manager_terminal_firefox.py` runs the same integrated panel
and synthetic worker on the retained Playwright Firefox artifact. Run in a
disposable network namespace with only loopback up and the driver pre-cached:

```sh
PYTHONPATH=src uv run --offline --no-project --with playwright==1.65.2 python -B \
  tests/smoke_web_manager_terminal_firefox.py --firefox /path/to/retained/firefox
```

`tests/smoke_web_manager_same_tab_native.py` probes stock OpenCode 2.4.1 on
sibling loopback names, with no manager grant. It takes `--chromium` and
`--opencode`.

## Host owner/listener admission

The lab transport does not plug into the ordinary `web_session()` call.
That call receives a copy of the owner's connection, not its original
foreground lease and worker. The original guest proof is prepared before
owner startup, and the guarded owner currently refuses that composition.
Preserve the guarded runtime and stop checks; do not make a new owner or
retry as an ordinary launch when these checks refuse.

The old Gateway pins its literal loopback listener and authority, and the
private managed Gateway uses one reservation with native forwarding for
unclaimed requests. Neither is a two-origin admission dispatcher. A
future foreground mode must reserve and verify both actual listeners
before accepting traffic, derive separate scoped HTTP authorities, and
admit only explicit bootstrap routes until pairing is positively bound.
Never forward an unclaimed manager request or rewrite a sibling Host or
Origin to pass the legacy checks. The manager reservation does not spend
another claim on the same native owner.

`tests/test_web_manager_owner_admission.py` uses real ephemeral listeners
and lifecycle locks with synthetic engine inspection/readiness. It
confirms guarded-owner and duplicate-claim refusal, unchanged literal
ingress, and no pairing verifier or approval on observed owner, listener
or stop-intent loss. This does not start native pairing or prove a
production owner/listener composition.

### Dual prelisten reservations (unserved)

`web_manager_reservations.DualReservations` reserves two distinct ephemeral
IPv4 TCP sockets on `127.0.0.1`. Reservation does not listen or accept, and
the component never resolves names or imports browser input. The private pair
assigns roles at allocation and derives
`native.<label>.localhost` and `manager.<label>.localhost` from a fresh 128-bit
random label and the original kernel-assigned ports. These are HTTP authority
labels, not changes to the Gateway's literal loopback URL or ingress checks.

The host can take the exact pair once. Rechecking that handle requires both
original prelisten socket objects with their pinned descriptors, device/inode,
and addresses; reconstruction, role swapping, and reacquisition are not
supported. A socket check failure permanently fences both roles. The future
owner verifier must establish its own authority and call `fence()` on
owner/stop loss. An unfenced or current allocation is not positive owner
evidence. Exact local `close()` is independent of admission and attempts both
roles, retaining a per-role close result; it never closes a replacement
descriptor or upgrades an uncertain result on retry. Partial construction
returns no pair, attempts cleanup, and reports any unconfirmed close without
raw errors.

`activate()` is a separate, one-way testable transition for the exact
already-claimed pair, on the original foreground thread. It checks both
sockets before and after each of two host rechecks: first with both sockets
bound but not listening, then with both listening on their original ports.
The host recheck receives the exact original prelisten pair and one absolute
monotonic deadline; it must return the same, independently held scope by
identity both times. It runs synchronously outside the socket-state lock, so
fencing can close both roles during a recheck. The deadline is cooperative:
a late reply is refused, not a way to interrupt a hung callback.

`activate()` returns an exact listening-phase receipt, not authority to
serve. There is a small kernel backlog but no acceptor, dispatcher or
fallback. A refused attempt fences both roles and attempts their exact
local close; `ActivationError.retirement` holds the retained per-role
receipt. A foreign claim or non-foreground call does not start an attempt.
An interrupted attempt also tries local close and propagates the interrupt;
`close()` retrieves the retained result. Once listening, observed socket
loss or an explicit fence closes both roles. No receipt proves owner
attestation, worker retirement or drain.

### Paired acceptors (internal, no routes)

`web_manager_acceptors.PairedAcceptors` can spend the exact activated
allocation once on its original foreground thread. The two acceptor
threads cannot accept before both starts are confirmed. Each uses its
original role and listener, with nonblocking accept serialized against
listener close. One pending connection per role is charged to that acceptor
until exact rejection or transfer to a single bounded `AcceptedWorkers`
registry. The accepted stream's local address must be the role's original
address. No application bytes are read by the acceptors; the registry
accounts for the worker before calling its one explicit role handler.
An unclaimed connection closes locally, never through the other handler or
a native relay. No real handler or launcher entrypoint is wired.

The trusted observer must freshly return the activation's exact original
scope, within an absolute monotonic deadline, on the foreground, acceptor,
and worker threads. These checks are bounded observations, not an atomic
lease grant. `GuestOwnerProof._in_original_scope()` reads the foreground
`LIFECYCLE_LOCK` context variable; acceptors and handlers here run in
fresh contexts rather than inheriting it. The offline negative test shows
refusal for an observer requiring that context. Neither copying context into
a worker nor treating previous foreground success as authority is supported.

Revocation closes the original listeners and wakes registered workers,
without claiming they have joined. The drain receipt reports each acceptor,
each original listener close, and the worker registry independently. A
known pending join can only be rechecked on this coordinator; an ambiguous
start or unverified close cannot become verified through retry. Keep the
original allocation, coordinator, workers, and owner on uncertainty. These
are local transport verdicts, not permission to release the lease, sync
history, or stop native work.

### Original owner observer (unserved)

`web_manager_owner.bind_owner()` accepts only the actual `GuestOwnerProof`,
on the thread that made it and while its original foreground context is
held. It rechecks current owner evidence, spends the same one-shot claim
used by the literal Gateway, and binds the exact claimed pair to that
owner identity at both activation barriers. It returns unstarted paired
acceptors. A copied receipt, foreign allocation, or supplied witness
cannot substitute for the original.

For worker and acceptor observations the binding calls only the original
proof's `current()`. This rechecks the kernel flock (including fdinfo),
stop token, registered workspace identity, exact child/connection, and
immutable running instance, with lifecycle facts checked again after
inspection. It does not enter the foreground context, acquire the lease,
start a native helper, or authorize operations. The sole engine query
is the existing private, providerless inspect by immutable container ID;
the timeout is capped by the remaining observation deadline. The seam
serializes observations, never caches a positive result, and refuses a late
or lost observation rather than reissuing authority. This is observation of
launcher state, not a claim about engine-internal bookkeeping or an atomic
fence against all concurrent changes. The coordinator fences both roles and
registered workers on loss.

The local owner-observer tests use actual owner/proof objects, synthetic
child processes, kernel flocks and transient listeners. They verify loss of
stop intent, even during inspection, the original child, the flock despite
retained foreground context, and the original run generation. Engine
inspection and private native readiness are synthetic. Guarded and
attach-only paths remain excluded; there is no launcher or serving wiring.

### Role and phase ingress (unserved)

`web_manager_ingress.bind_ingress()` adds an input-only bootstrap boundary
to the original owner-bound acceptors. It uses the exact active worker and
role registration, not a supplied socket or a claimed URL. The original
listener determines `Host` and `Origin`. The private phase observer must
return the exact current snapshot for that listening pair, replacing the
snapshot on every transition. Only these HTTP/1.1 requests are admitted:

| Role | Method and exact path | Phase | Body |
|---|---|---|---|
| Manager | `GET /studio` | Invited | Empty |
| Manager | `POST /studio` | Invited | `invite`, `key` |
| Manager | `POST /studio` | Registered | `slot`, `commitment`, `proof` |
| Native-facing frame | `GET /oc-box/studio/frame` | Registered or pinned | Empty |
| Native-facing frame | `POST /oc-box/studio/frame` | Pinned | `binding`, `opening` |
| Native role (before-mount opt-in) | `POST /oc-box/studio/before-mount/challenge` | Exact verified 302 written | `slot` and exact native cookie |
| Native role (before-mount, without stock-entry opt-in) | `POST /oc-box/studio/before-mount/confirm` | Mount challenge offered | `challenge`, `proof`, and exact native cookie |
| Native role (stock-entry opt-in) | `POST /` | Mount challenge offered | `challenge`, `proof`, and exact native cookie |
| Native role (stock-entry opt-in) | `GET` of one exact startup-read path below, without query | Exact entry reply written; original launch still current | Empty; exact native cookie |
| Native role (stock-events opt-in) | `GET /api/event` without query | Exact entry reply written; original launch still current | Empty; exact native cookie |
| Native role (selected stock session opt-in) | `POST /server/<original-server-key>/session/<bound-id>` instead of `POST /`; then exact GETs below | Mount challenge offered for POST; checked entry and live `server.connected` stream for GETs | Same mount proof for POST; empty for GETs; exact native cookie |
| Native role (pinned 2.4.1 entry only) | `GET` of one exact stock manifest path | Exact entry reply written; original launch still current | Empty; exact native cookie |
| Native role (selected stock session only) | `GET` of one exact session/file preload manifest path | Digest-pinned selected-session entry written; original launch still current | Empty; exact native cookie |
| Manager (explicit post-pair opt-in) | `POST /oc-box/studio/document` | Document ready | `slot` |
| Manager (explicit post-pair opt-in) | `POST /oc-box/studio/document` | Document challenge issued | `challenge`, `proof` |
| Native role (explicit return-observation opt-in) | `GET /` | Checked pairing written; document pending or proved | Empty; exact native pair cookie only |

Headers are limited to 8 KiB and 32 fields. Forms have exactly the canonical
length and ordered fields, each encoding a fixed 32-byte value. A document
GET may omit `Origin`; any supplied Origin must match its own role. A POST
must carry the exact own Origin, including the native frame form shape
observed in the retained Firefox fixture. Neither a sibling Origin,
`null`, a referrer, nor Fetch Metadata substitutes for it. Keep the tested
same-origin form/referrer behavior when adding documents; the unserved
frame path is not a stock pairing-code path.

The worker reads one request under a single deadline. Duplicated headers,
ambiguous framing, proxy/upgrade headers and already queued surplus are
refused. Credentials are refused except for the opt-in native cookie operations above.
The last nonblocking peek is not proof that no
additional TCP bytes can arrive later; there is no second dispatch. The
owner, exact worker and phase are rechecked before invoking the explicit
handler. The generic handler gets a typed request and a worker-local
guard, not the socket or raw headers, and has no default response or
fallback. The synthetic loopback tests are not a new browser acceptance.

### Host possession state and local response witness (unserved)

`web_manager_possession.bind_possession()` uses the exact owner-bound
activation, role worker, and immutable ingress phase snapshot. The
foreground reserves one code for the original listening pair via a
trusted private callback. The state has one invitation, one enrolled tab
key, one pinned frame commitment and one matching opening. It keeps the
lab's fixed-width WebCrypto/HMAC and frame transcript bytes. State changes
and consumption are serialized and expire after at most 30 seconds. The
first submission of the unused invitation can still come from a copy
opened in another tab. A copied binding by itself does not open the
commitment; a party able to capture the complete unused opening can race
it. No host step attests a preselected physical tab or browser process.

Only the exact admitted native frame POST can spend the retained code.
It closes bootstrap ingress and passes the private code once to the
trusted native relay callback. Manager and frame-document callbacks get
only public bootstrap values, never keys, openings, codes, credentials, or
raw request/socket access. There is no Basic-auth input, retry, or native
fallback. The code, invitation, key, and other private state are neither
logged nor persisted; dropping references is not guaranteed erasure.

The private response seam accepts a bounded, checked native redirect only
for the exact attempt. It refuses unexpected fields, leaked code or Basic
auth, unrelated attempts and an invalid cookie/redirect shape. It writes
the unchanged bytes on that same registered frame worker, or records no
success. Revocation, expiry, owner loss, a partial write or a stale result
cannot mint a witness. The exact complete local write yields a typed
digest/worker/enrollment witness that the original foreground can take at
most once while the original owner is still current. This proves neither
browser receipt or cookie storage, nor native authentication or manager
approval. Local failure cannot recall bytes already written or undo a
native request. The strict response envelope has only synthetic coverage;
these tests do not extend the earlier stock browser/native results.

### Original native pair transport (unserved)

`web_manager_native_pair.OriginalPairTransport` supplies the two fixed
possession producers for the exact owning proof. It does not construct
or borrow a literal Gateway or publish a route. It reuses the OGD v3
providerless exec process and strict retirement mechanics, without making
the legacy Gateway's listener/registry proof accept sibling authorities.
The exec selects the immutable container and original literal native
loopback endpoint; the HTTP `Host` and `Origin` are the original
native-facing sibling authority, never the manager's. No host socket dials
the native service.

| Scope | Fixed exchange | Native credential |
|---|---|---|
| Original foreground, before accepting | `GET /api/info` (must refuse), `GET /api/info` (exact version/PID/endpoint), `POST /api/pair` | None for the refusal control; the original owner Basic credential on the two private mint-side requests only |
| Exact registered frame worker and attempt | `GET /auth/connect/<retained code>`, then `GET /api/info` (exact version/PID/endpoint) | None on redemption; only the checked native cookie on its private identity check |

Mint uses a retained foreground count, not a synthetic accepted worker.
Redemption uses the existing registry activity on the exact native role,
exchange and possession attempt. Between those stages only the private
reservation holds the code. Every exec requires request acknowledgement,
bounded native reply and `END`, and exact OGD `CLOSED`, pipe EOF and clean
reap before its result can be used. Closure uncertainty retains the
original process in its own count; `mint_retired` is not owner-release
authority. There is no resend, forced success or raw relay fallback.

The reply still goes through the possession validator and exact frame
write. Cookie authentication over the private relay is not browser
authentication. The loopback tests use the real framed worker and
synthetic native replies; there is no engine or browser acceptance.

### Post-pair manager document possession (unserved)

The explicit `document` callback on `OriginalPairTransport.bind()` enables
the two post-pair forms only after the bridge's checked native result and
the complete local write on the exact original frame worker. The state
pins both original records by identity. This is separate from the legacy
local-write-only `take_response()` path. The exact manager-role worker can
request one nonce using the enrolled slot and submit one proof under the
same original manager authority. No browser-facing handler receives the
native cookie, its digest, the pairing code, or owner Basic credentials.

The WebCrypto input is HMAC-SHA-256 of
`oc-box/studio-manager/document-key/v1\0` followed by the raw 32-byte slot,
using the original document's in-memory enrollment key. That result is
the subkey for HMAC-SHA-256 of
`oc-box/studio-manager/document-proof/v1\0` followed by the raw 32-byte
challenge. `\0` denotes a single NUL byte. The host drops the ordinary pin
key at pinning. The subkey verifies only the issued nonce in this phase;
it cannot answer old pin challenges or open a replacement document.
The nonce is public, expires after at most eight seconds within the
original deadline, and a submission for that exact nonce spends it even
on a bad MAC. There is no reissue or key-recovery fallback. The unused
initial invitation still binds on first successful use, and capture of
the complete unused proof can still race consumption.

The original foreground can take the typed `DocumentPossession` once,
with current bounded owner evidence and the same pairing/write records.
It proves possession of the enrolled manager document's key at submission,
not ongoing browser liveness, frame navigation, cookie storage, or a
manager grant. A different key, stale or substituted frame record, or
owner/phase revocation cannot yield this receipt. The transport record is
the earlier checked private cookie exchange, **not** a fresh browser-side
native authentication observation. Undetected iframe navigation cannot
be inferred from the manager's MAC, `WindowProxy`, or headers.

The synthetic loopback tests also verify that `ManagerJoin` rejects a
`DocumentPossession` in place of its independent manager-browser grant,
and that its existing literal-only scope cannot stand in for the sibling
authorities. Neither check is weakened; no approval callback is invoked.

### Native-role return observation (unserved)

`OriginalPairTransport.bind(..., native_return=True)` optionally admits
one post-write `GET /` on the original native listener. This uses the
request shape stock navigation can send; an absent HTTP Origin is allowed
on this GET, but any supplied Origin must be the native site's own. Only
this operation accepts a cookie, and only the single native cookie named
for that authority. The private transport compares the presented cookie
against the digest of the one issued in the exact checked pairing reply.
It does not retain or replay the raw issued cookie. No cookie reaches a
manager handler.

On the exact registered native request worker, the existing counted OGD
bridge tests the **presented** cookie with `GET /api/info` against the
original owner, version, PID and endpoint. It requires fresh owner checks
and exact relay retirement. No response is written to the browser on this
probe: it neither serves nor proxies stock `GET /`. The original foreground
may take the short-lived `NativeRoleObservation` separately from the
document receipt, before consuming `take_document()` and clearing the
state. The observation identifies its own request and the original
response/pairing records; it makes no frame identity claim.

A different client sending the same cookie and headers can satisfy this
check before the original iframe. The loopback test deliberately sends
that copy first and demonstrates one observation and **no** `ManagerJoin`
authority. The native POST proved possession of the old pre-native
document; the stock redirect destroys that document. Neither a shared
cookie, a new TCP worker, recorded headers, nor the parent's surviving
`WindowProxy` tells the host which document made the subsequent request.

### Before-mount document proof (one lab case)

`tests/smoke_web_manager_before_mount.py` exercises a different handoff
while the **pre-native document is still alive**. Its same-origin
redemption uses `fetch` with `credentials: "same-origin"` and
`redirect: "manual"`. The private fixture writes the exact stock `302`,
including `Location: /` and the native cookie, without rewriting anything.
The document requires an opaque redirect result. It does not read the
cookie, follow the redirect, or let a native root request through yet.

The same document then requests one fresh challenge with the browser's
native cookie, and answers it with that cookie and an HMAC from its
original in-memory opening. The HMAC input is
`oc-box/studio-manager/before-mount/v1\0` followed by the raw slot and nonce.
The host binds the challenge to the original opening, the exact completed
pairing response, and the original pinned native owner. It spends the
challenge once and does one bounded, cookie-only `/api/info` round trip,
checking the source PID, version and endpoint before replying `204`.
Only then does the document explicitly navigate its own iframe to `/`.
There is no new iframe, tab, login form, storage read or native-script edit.
The browser automation observes the mount for the test; frame handles are
not inputs to the proof.

One case passed in system Chromium and one in the digest-checked retained
Playwright Firefox 159.0 artifact, each with the digest-pinned stock
OpenCode 2.4.1 and a disposable loopback-only namespace and lab profile.
Both supplied the exact cookie and opening-derived proof without an
early root request; the one existing iframe then reached the stock root,
with no cookie on the manager origin. These are private fixture results:
the bounded native query is not production OGD accounting, and the
retained Firefox artifact is not ordinary Firefox or Brave acceptance.
The opt-in runner takes `--opencode` and exactly one of `--chromium` or
`--firefox`; it refuses a network namespace with a non-loopback interface.

This improves the **launch** evidence: the document retaining the original
opening presented the newly issued cookie before permitting the stock
mount. It does not attest physical iframe identity after navigation, or
distinguish a client that captured both the opening and cookie. As before,
an unused invitation is a first-use bearer. No manager grant or approval
is produced.

### Owner-bound before-mount handoff (unserved)

`OriginalPairTransport.bind(..., before_mount=True)` adds only the two
fixed native-role POSTs above. It is off by default and cannot be combined
with the cookie-only `native_return` probe. The host derives the expected
opening proof when it admits redemption and retains no raw opening for
this step. It arms the challenge only after writing the original, checked
302 and pinning its `ResponseWitness` and counted `_CheckedPairing` record.
Both POSTs require the originally issued cookie on the original native
listener. The challenge returns only a nonce, expires within eight seconds
and the original launch deadline, and a matching confirmation spends it
even on a wrong MAC.

A matching proof and cookie allow one native-worker OGD `GET /api/info`
with that presented cookie and no Basic auth. Only after exact reply,
original PID/version/endpoint validation, relay retirement and current
owner checks does the worker write the fixed empty `204`. The original
foreground can take the resulting `BeforeMountAssociation` once. The
manager document challenge is separate and opens only after this step.
The host does not serve the stock view or activate any launcher route;
the browser's explicit same-iframe navigation is the lab behavior above.
The two host checks exercise counted synthetic transport, not a second
browser acceptance.

### Stock mount admission: a bare GET is still closed

A verified before-mount association records the worker's check of the
original opening and the just-issued native cookie. `location.replace("/")`
then starts a **new** request and replaces that document. It cannot
attach the bootstrap's proof as a header or body to the navigation GET.
The cookie and Fetch Metadata are not unique to the initiating document,
and the surviving `WindowProxy` is not that document. The owning test
sends two byte-identical native root GETs after the before-mount confirmation:
neither reaches the native relay. Opening a one-shot cookie-only gate
would simply let the first matching request win, including a copy.

Putting a nonce in a fragment cannot help the listener: fragments are
not sent. A query/path ticket is exposed to URL handling and may be
copied before consumption; even a one-shot ticket is not a reason to put
authority in URLs, history, referrers, or logs. Fetching the stock HTML
does not navigate a document. Installing it with `srcdoc` or a blob
would not be stock navigation on the reserved native origin. A redirect
from a proof-bearing request to a bare GET loses the proof on the
request that would actually receive stock HTML.

A real **same-iframe form POST to the canonical native root** with a
bounded, one-use mount proof in its body is a candidate for authenticating
a *single* navigation without URL credentials. It would have to spend the
exact launch association
and carry the issued cookie on the original native role, fetch only a
reviewed fixed stock entry request, and return the checked native
document on that same POST response. It would still not identify the
new document for subsequent requests. In particular, serving only the
entry HTML is not a stock app mount: the stock app still needs its
resources, native API and upgraded connections. The paired ingress has
no reviewed policy for that request graph. The lab forwards native GETs
as a fixture, and the legacy managed Gateway's raw fallback is not an
admission policy for these sibling roles. Neither can be used to finish
this path. A complete mount must review the exact stock request graph,
boundary and retirement behavior, and verify POST navigation/reload
behavior without changing the app or broadening native fallback.

### Proof-bearing native entry and finite startup reads (unserved)

`OriginalPairTransport.bind(..., before_mount=True, stock_mount=True)`
opts into the canonical-root **form POST** shape above instead of the
empty `204` confirmation route. It consumes the same one-use opening
proof and exact native-role cookie. The original owner is verified
through counted OGD, then the same admitted worker fetches exactly
stock `GET /`. It relays the checked bytes unchanged on that original
POST response. There is no ticket in the URL, redirect to a bare GET,
or new automatic/default route. The before-mount association is recorded
only after the checked write and a current owner recheck.

This finite read set follows the pinned 2.4.1 `health-CjWOjAtR.js`
`server.info()` check and `current-DcmQlL4X.js` global bootstrap (`vp`).
That bootstrap calls the default `location.get()` and `project.list()`
without arguments; its config bootstrap is local. The paired
`promise-BNJNLAvU.js` client and retained 2.4.1 OpenAPI describe the
literal routes. The optional query parameters in that client are not
part of this initial profile.

| Method and exact path | Query | Checked JSON body |
|---|---|---|
| `GET /api/info` | None | At most 8 KiB; original native version, PID, and endpoint |
| `GET /api/location` | None | At most 4 KiB; exact owned container directory and its project metadata |
| `GET /api/project` | None | At most 8 KiB; at most 16 distinct project metadata rows for the owned directory or explicit `global` sentinel |

These are admitted together, at most once per path, after writing the
exact entry and before the original entry deadline. All require the
native role, its issued cookie, current owner and exact counted relay
retirement. Location and project first recheck native identity via a
private cookie-only `/api/info` on the same admitted worker. A global
project's `/` sentinel is metadata only, not permission to query `/`
or a different directory. Unknown shapes, worktree lists, commands
and icons in a project response fail closed rather than being
silently projected or rewritten.

The envelope remains bounded `200` with exact `Content-Length`, at
most 8 KiB headers, expected MIME and closed headers. Redirects, new
cookies, upgrades and alternative framing remain refused. The focused
synthetic OGD check exercises all three reads and rejects an expanded
location query without dispatch. This is not a native frame observation,
full startup, live browser run or grant.

### Pinned eager stock asset graph (unserved)

The digest-pinned 2.4.1 executable used by the retained lab fixture has a
9,401-byte `index.html`. The checked-in manifest is its exact eager
asset graph: direct entry links, static JavaScript imports, local CSS
references, and web manifest icons. It has 156 literal paths and
8,377,299 decoded bytes, with a largest resource of 1,145,459 bytes.
The offline builder checks the executable and entry digests and parses
module declarations without linking or evaluating them. It does not
grant the whole embedded file table or follow dynamic imports.

Only the exact checked entry arms the manifest after its response is
written. Each canonical path gets a bounded GET on the original native
role with the issued cookie and current owner, at most once after
cookie admission. Up to six asset workers run concurrently under the
original launch deadline, with a separate bounded request deadline;
no launch or grant lifetime is extended. Each response must match
its expected MIME, exact size and SHA-256 digest, closed headers, and
counted OGD retirement. The bytes are sent unchanged. No wildcard
namespace, path normalization, or fallback turns an unlisted resource
into an admitted one.

The one focused test uses the real embedded entry, main module and
stylesheet as synthetic HTTP response bodies through counted OGD. It
confirms both assets are sent unchanged and refuses `/sw.js`, a real
embedded file outside the manifest. Those bodies were prepared as
follows, without starting native or a browser (the generator and
manifest named here have since been removed):

```sh
fixture=$(mktemp -d)
node --experimental-vm-modules tools/build_stock_asset_manifest.mjs \
  /path/to/pinned-opencode "$fixture" > "$fixture/manifest.py"
cmp src/oc_box/web_manager_stock_manifest.py "$fixture/manifest.py"
OC_BOX_STOCK_ASSET_FIXTURE="$fixture" PYTHONPATH=src:tests python3 -B \
  -m unittest test_web_manager_native_pair.OriginalPairTransportTests.test_exact_241_stock_entry_admits_manifest_assets_only
```

The six asset workers still contend for serialized fresh owner
observations; 156 assets each require multiple checks, not a single
check for the whole graph. They can exhaust the existing launch and
per-request deadlines on a real engine. The entry deadline for the
finite reads is also unchanged. There is no authorization cache or
deadline extension here. Measure one actual scoped integration before
claiming a mount or considering a reviewed, revocation-safe optimization.

This does not validate live stock framing, browser scheduling or a full
mount. Lazy imports beyond the selected-session preload manifest below,
service workers, later location/session-scoped APIs, mutations and
upgrades remain refused.
Review the remaining runtime graph on the supported
builds and browsers. Upgrades need explicit route and handshake
admission, an exact counted worker, bounded I/O and independently
verified retirement. Do not infer authority from an archive prefix or
fill the gaps with transparent native forwarding. The real same-iframe
form navigation and stock reload behavior still need browser validation.
No manager authority changes.

### Stock startup event stream (unserved)

The pinned 2.4.1 `solid-CXP1Pa9f.js` startup connection calls
`event.subscribe` without `types` and waits for `server.connected`
before it marks the connection ready. The generated
`promise-BNJNLAvU.js` client issues `GET /api/event` as a Fetch stream,
not an upgrade. The native `server.event` implementation writes the
empty-data `server.connected` event and heartbeat comments as
`text/event-stream`.

The explicit `stock_events=True` transport opt-in (with `stock_mount`)
admits one exact unqueried GET on the original native listener after
the checked entry write. It requires the issued cookie and current
owner; the stock Fetch `Accept: */*` and explicit `text/event-stream`
are accepted, but not a body, `Last-Event-ID`, range or upgrade. It
does a private counted `/api/info` check on the same worker, then
opens the fixed cookie-only event request. No bytes from the browser
are relayed after that request.

The stock SSE preface must be a bounded checked `200` with the native
stream headers and chunked framing, followed by `server.connected`.
Raw response bytes are forwarded unchanged. Without a validated
preface there is no response; later malformed framing closes the
stream. The pump keeps one OGD data frame after the bounded prefix,
returns credit only after a bounded prefix copy or complete socket
write, and requires exact counted cancellation, pipe EOF and clean
reap on termination. Idle browser disconnect or surplus browser
bytes stop delivery. The original setup deadline and absolute
launch lifetime are not extended, and periodic fresh owner checks
continue during idle streaming. No reconnect, replay, or fallback
is admitted by this lane.

The focused synthetic loopback check observes the split first event
before native EOF, refuses a query variant before dispatch, and
verifies native peer close and worker drain after browser disconnect.
The exact stock wire envelope and browser startup timing still need
an integrated scoped run. No complete mount, native frame identity,
or manager authority is claimed.

### Selected stock session: first timeline reads (unserved)

The pinned 2.4.1 assets give two distinct request groups. In
`solid-CXP1Pa9f.js`, `server.connected` refreshes active sessions,
directory location, VCS and project metadata. The selected session
route (`route-C828EcrQ.js`) waits for connection, resolves the root
and its direct children in parallel, then syncs the transcript and
inbox. `current-DcmQlL4X.js` defaults to the compact timeline, so
the first page is **40** messages, newest first; 20 is the alternative
for a different client preference. This profile requires no browser
profile changes. The exact query order and encoding come from the
pinned `promise-BNJNLAvU.js` SDK, not a decoded parameter allowlist.

`OriginalPairTransport.bind(..., stock_session=<selected-root-id>)`
is an internal foreground opt-in requiring both stock mount and stock
events. It freezes the selection and pinned container project before
navigation. No browser path, recent row, child, SSE event or manager
request can choose a different ID. The one existing proof-bearing POST
must land on the canonical selected route on the original native
listener. The worker verifies cookie-only native identity and that the
selected root is unarchived in the pinned workspace, then serves only
the digest-pinned stock entry. Bare GET navigation, root-form fallback
and reload do not get a mount.

Only while the original checked event stream is open, after writing its
`server.connected` preface, admit these exact native-role GETs:

| Request target | Uses | Response check |
|---|---:|---|
| `/api/session/active` | 1 | At most 4 KiB; empty or the selected ID only |
| `/api/project` | 1 | At most 8 KiB; the existing checked project refresh, separate from the pre-event bootstrap read |
| `/api/location?location%5Bdirectory%5D=<pinned directory>` | 2 | At most 4 KiB; exact directory and project |
| `/api/vcs?location%5Bdirectory%5D=<pinned directory>` | 1 | At most 4 KiB; exact directory and bounded branch metadata |
| `/api/session/<bound-id>` | 2 | At most 8 KiB; exact root, directory, project and unarchived state |
| `/api/session?limit=200&order=desc&parentID=<bound-id>` | 1 | At most 64 KiB; at most 200 distinct in-scope direct children |
| `/api/session/<bound-id>/message?limit=40&order=desc` | 1 | At most 128 KiB; at most 40 messages, first page only |
| `/api/session/<bound-id>/inbox` | 1 | At most 32 KiB; at most 32 entries for this root |

The second location use covers connection and route context lookup;
the second root use covers the overlap of active refresh and route
resolution. Directory values are generated using the SDK's
`URLSearchParams` encoding. No arbitrary range, location override,
cursor, child navigation, or alternate page size is admitted. Cursors
may be present in native JSON but cannot authorize a follow-on request.
Every admitted request gets a fresh counted `/api/info` check; active,
children, timeline and inbox also bracket the native read with checked
root detail. This is not a native atomic snapshot. Successful replies
are bounded, checked, and returned byte-for-byte, not synthesized or
treated as proof of browser identity. Cookie-admitted failed reads
also consume their allowance; no retry or fallback is created.

The focused counted loopback check mounts the selected route with a
synthetic entry pin, keeps SSE open while all eight paths return
unchanged native replies, refuses wrong-role/cookie and out-of-scope
requests before native dispatch, withholds a cross-directory response,
and verifies final peer close and worker drain. It does not run stock
assets, a browser or an engine.

The 30-second possession lifetime (or the earlier reservation
expiry), five-second ingress setup/request budgets, and existing
mount and pre-event read deadlines are unchanged. The post-event
profile can make up to 28 counted exchanges over at most ten browser
reads, with fresh serialized owner observations in addition to the
asset work and stream checks. A synthetic pass cannot measure that
contention or verify browser scheduling against the locked post-write
mount publication. Measure those deadlines and the request graph on
the exact combined candidate before considering any
revocation-safe optimization. Do not solve stalls with a longer
bootstrap TTL, cached owner authorization, retries or generic forwarding.

This is the read policy for the first timeline, not a verified iframe
mount. The fuller directory sync (including provider/model,
agent/command, integrations/MCP,
worktrees and shell listings), permission/form side effects and
optional views remain outside this batch. Neither a terminal
WebSocket nor Send/inbox mutations are admitted; each needs a
separate reviewed transport and lifecycle policy. The combined
stock-browser and external-host release gates remain in force.

### Pinned selected-session and file preloads (unserved)

The digest-pinned 2.4.1 entry module calls the `T1` session route
loader for `route-C828EcrQ.js`, in parallel with `w1.preload()` for
`file-BzMsUzjz.js`. Their Vite preload lists contain 126 unique paths,
84 already eager. The offline builder checks the two literal loaders
and follows static JS declarations and CSS references without
evaluating modules or following other dynamic imports. The closure
adds exactly 42 paths (31 JS, 11 CSS), 1,873,422 decoded bytes,
with a largest resource of 739,273 bytes. Each literal path, size,
and SHA-256 is recorded separately from the unchanged eager graph
in `web_manager_stock_manifest.py`.

The extra paths are available only after the checked, digest-pinned
entry for the original foreground-selected root has been written
and its mount published. They can arrive before `server.connected`;
the stream gate still applies to the session reads above. A root-only
stock entry does not admit them. The original native role, exact
issued cookie, launch, worker and fresh owner checks still apply.
The eager and selected graphs share the six-worker asset limit and
the existing per-request and absolute launch deadlines. Each exact
path has one cookie-admitted counted exchange, including on failure.
Ranges, alternate spellings and query variants are not admitted.
The existing MIME, size, digest, header and drain checks apply before
forwarding any bytes. There is no launcher response cache, path
fallback, server-side preload or alternate transport.

The focused synthetic check uses the exact extracted bodies and
covers the full preload batch, selected vs. root-only admission,
and same-length body substitution refusal with verified counted
retirement. That fixture was prepared as follows, without running
native or a browser (again with the since-removed generator and
manifest):

```sh
fixture=$(mktemp -d)
node --experimental-vm-modules tools/build_stock_asset_manifest.mjs \
  /path/to/pinned-opencode "$fixture" --session-fixture > "$fixture/manifest.py"
cmp src/oc_box/web_manager_stock_manifest.py "$fixture/manifest.py"
OC_BOX_STOCK_SESSION_ASSET_FIXTURE="$fixture" PYTHONPATH=src:tests python3 -B \
  -m unittest test_web_manager_native_pair.OriginalPairTransportTests.test_exact_241_selected_session_preload_batch
```

The maximum asset fan-out for this profile is now 198 paths; serialized
owner observations can still exhaust the unchanged time budgets.
The focused test does not measure cold browser fan-out, prove live
HTTP/SSE framing, or verify selected-session form navigation and
timeline rendering in the original iframe. The internal foreground
launcher can supply an explicitly selected root as described below. The combined browser and
external-host gate remains, including which further directory context
is needed for rendering. Preloading file and terminal UI code does
not authorize file reads, terminal WebSockets, Send, or any mutation.

### Approved product boundary: authorize the manager, not an opaque iframe

Use the separately approved manager-document authorization contract for
the combined release. It authorizes a particular live manager document
to operate on the original workspace service. It does not claim that a
particular native document is still open, selected, focused or authenticated.
This approves the product boundary, not a bypass of implementation,
security review, or installed-browser and external-host checks.

1. **Authentic launch.** Require the original owning lease, immutable
   native service generation, reserved sibling roles, exact redemption
   response and before-mount association. If the contract says the stock
   app mounted, require a separately verified mount, not the `204` or a
   cookie-only GET. Bind the enrolled `DocumentPossession` to those exact
   original records. An unused invitation remains a first-use bearer.
2. **Current manager document and service.** Require continuing
   manager-origin document authentication, separate from the one-shot
   bootstrap proof. For example, a separately scoped in-memory document
   key could answer short-lived, operation-bound challenges for this
   grant; no signing oracle, stored bearer, or reuse of the spent
   bootstrap key. Recheck the original owner, listener roles, service
   generation and downstream native authorization on protected uses.
   Never export the native cookie or owner credentials to the manager.
3. **Independent approval and loss.** Present the exact workspace and
   finite capabilities in a separate foreground review; make clear the
   grant is to the manager document and does not attest the live native
   iframe. Revocation, expiry, lost or replaced document, owner/role
   loss, and uncertain retirement fail closed. No auto-rebind or grant
   on browser navigation. Keep downstream operation reviews and counted
   drain requirements unchanged.

Implement this as a separate authorization subject, not a reinterpretation
of `ManagerJoin`. Leave that legacy prototype's gates unchanged. Use only
the exact approved launch records, current manager document proof and
original service to issue and recheck a scoped grant. Until the checked
implementation and host approval exist, no protected route is enabled.

The unserved read-grant adapter now consumes the exact paired launch
and document records in the foreground and verifies an operation-bound
manager proof on each read. When stock entry and manager reads are both
selected, their admission phases remain separate: approving the manager
does not spend or widen the native role's reviewed first API read. The
internal stock-entry composition can explicitly bind the Status-only
responder (`manager_status=True`). With independent foreground approval,
a valid Status proof returns one bounded, no-store JSON response on the
exact manager worker. It uses the original registration and immutable
container ID, with no storage or session-history scan, and runs the
existing workspace Status projection. It rechecks admission before
collector work and before releasing the result. Two synthetic loopback
checks exercise the real collector and projection with fake engine replies
and verify that owner loss after projection suppresses the response.

The internal `manager_workspace_reads=True` option additionally permits
separate foreground approval for Logs, Storage inventory, and explicit
Measure. The closed read protocol returns only the current workspace's
validated activity or preparation entries, or the selected workspace's
project/private-home/layer storage projection. Inventory does not scan for
sizes or sample system or host storage. Measure is a distinct proof and
uses only the pinned project, original container and attached local
private-home volume. This adds no mutation responder, public activation
or installed launcher caller. Focused offline checks use
synthetic registrations, journal rings and fake engine replies, not a
live engine or browser.

The internal `manager_page=True` opt-in serves the fixed `/studio` page
and its literal packaged JavaScript paths only in the invited phase
on the original manager listener. The page consumes the fragment in
memory and clears it from the visible URL. The exact cookie-free
enrollment POST spends the invitation and returns only the 43-byte
public slot on its admitted worker. The original document uses its
in-memory WebCrypto enrollment key and that slot to prepare the existing
read client. Enrollment alone does not unlock any panel.

The same opt-in now creates one iframe and serves one fixed pre-native
document and its one packaged module on the original native listener.
The siblings are pinned in the bootstrap CSPs; only the public slot,
commitment, and binding cross origins in exact-window messages. The
pre-native document generates and retains its own opening, redeems with
a manual redirect, and submits the cookie and opening-derived proof on
the same iframe's canonical-root form POST. The existing counted
adapter returns the checked stock entry on that POST unchanged. No
stock asset, API, event or session route is added.

The manager treats the next iframe load only as a cue to request its
one-shot challenge. The host checks the original launch and document
records before acknowledging the manager proof with an empty `204`.
The checked pairing and mount writes are serialized with their phase
commits, so browser follow-up cannot observe a not-yet-accounted write.
This proves neither continued iframe identity nor approval. The issued
`ReadGrant` still requires independent confirmation of the original
foreground review. The manager's **Show approved panels** button asks
once per deliberate click; before approval the admission is silent.
When approved, the original manager document answers one fresh
`approval` challenge with its existing read key and an approval-specific
transcript. The result is a bounded, no-store JSON list of the exact
approved capability names, not a credential, launch proof, or new grant.
It is released once on the confirming worker. The packaged page shows
only the matching Status, Sessions, Logs, and Storage controls; Measure
is present only with its separate approval. Rendering does not fetch
data, and each actual read still needs its own fresh operation proof.
The manager leaves the original native frame in place. There is no
launcher or public activation.

The one opt-in check uses a disposable, loopback-only Chromium profile
with synthetic native HTTP, real counted OGD framing, and the packaged
browser modules. It observes one iframe on the synthetic entry, verifies
that an early browser check stays hidden, and uses the exact foreground
review to enable only the selected panels. It checks one real Status
projection with synthetic engine replies and observes the same native
frame document afterward. It is not stock OpenCode, installed-browser
acceptance, or a full native mount.
Run `test_fixed_browser_pair_releases_only_foreground_approved_panels`
from `tests/test_web_manager_native_pair.py` with
`OC_BOX_MANAGER_PAIR_CHROMIUM` set to the private fixture binary in a
network namespace with only `lo` up.

### Held foreground launch (internal)

`web_manager_foreground.launch()` takes the original, already-published
`GuestOwnerProof` on its main foreground thread under the exact lifecycle
lock. It requires the explicit read-only 2.4.1 mode and a locally selected
finite capability set. It binds the fixed manager and native pages, including
the already bounded stock startup event lane, and starts the original roles
once. It prints one short-lived invitation to the controlling terminal; it
does not open a browser, store the link, or consult any account or password.
An optional `selected_root` must come from the original foreground caller;
the launcher never reads a default, recent history, or a browser selection.
Before minting, the counted native role verifies the root's ID, directory,
unarchived root status and project. The fixed pre-native page submits the
mount proof in the same iframe to that exact route. The cookie-only mount
worker rechecks the root and project before fetching the pinned entry. A
failed selection never falls back to Home; an omitted selection keeps the
existing Home path.
The host waits for the typed launch records, shows the exact workspace and
capabilities on that terminal, and requires a new `APPROVE` line. The proof
records are not ongoing browser or iframe liveness. After approval, Enter,
interruption, the original owner/role fence, or expiry ends this browser run.

`web_manager_retained.prepare()` is the outer ownership path for this
internal launch. Call it for the original unstarted guest `Owner`, before
an ordinary workspace lock or owner context has entered. It holds the
actual `workspace_lock()` and the original foreground context outside the
caller's exit stack. The scope does not start the owner. Its trusted
foreground entry is for owner preparation; existing positive publication
pins the original worker, controller listener, address and acceptor. The
browser foreground refuses a proof not held by this exact retained scope.

Returning from a launch, refusal or interruption does not release anything.
`Owner.shutdown()` cannot unwind this owner through an ordinary exit stack.
The scope stays process-held with the original lock, owner, browser
transport and retirement handles. An explicit `release()` first needs
verified browser retirement and no admitted controller clients. It then
closes the pinned controller, joins its exact acceptor and uses the existing
no-force owner worker EOF/reap path before releasing the exact flock. For
a demonstrably unused scope it releases only that lock. A `waiting` result
names the pending browser drain or controller clients and may be rechecked
on the same scope. An `unconfirmed` result retains the handles, gives the
failed boundary, and does not authorize retries, history, stop, or a new
owner. There is no infinite wait, forced cleanup, or claim to retain a flock
after process death. The ordinary guarded launcher still does not select
this scope or start Studio; there is no public activation.

One offline check supplies the prior proof's typed records and synthetic
terminal input, uses real reservation/acceptor accounting, and verifies that
the original owner remains held on an injected unconfirmed drain. It does
not rerun browser/native pairing or validate an installed controlling
terminal or host lifecycle.
The outer-scope check uses a synthetic child and real flock and Unix
listener. It verifies that an interrupted launch and an ordinary unwind
leave the lock held, a pending browser drain cannot unlock, and the explicit
verified release makes the same lock available after EOF and exact reap.

In one loopback-only run with digest-pinned native 2.4.1 and lab Chromium
157.0.8103.78, the foreground invitation opened one tab with one iframe.
The iframe submitted the proof to the selected route 1.24 seconds after
navigation started. The counted, cookie-only root check and entry GET
completed by 1.40 seconds, but the prior Content-Length-only gate refused
the entry. No assets, event stream, or timeline ran in that browser trial.
The native response was one 9,401-byte chunk matching the pinned entry digest,
then the terminal chunk, with native's stricter `media-src 'self' data:`.
The selected lane now admits exactly that envelope or the existing fixed-length
envelope; it still rejects mixed lengths, trailers and any digest mismatch.
Selected JSON may also carry the observed
`Vary: Origin, Accept-Encoding`, with identity encoding still required.
Focused wire checks do not establish post-fix browser fan-out, event-stream
timing, timeline rendering, or external-host acceptance.

Still required before any route can be enabled:

- Integrate this exact binding into the locked owning launcher, retaining
  the owner through worker/relay drain and its separate lifecycle checks.
  Do not admit guarded or attach-only owners via this seam.
- Verify the exact native response envelope, counted transport and
  same-frame behavior with the supported native build and browsers.
  Never forward unclaimed requests or reuse the legacy literal ingress.
- Keep mount evidence and manager authorization distinct. The known
  before-mount association is not a continuing iframe proof, and a
  later cookie-only request cannot substitute for either the enrolled
  document or fresh original-service verification. Do not infer native
  selection or focus from iframe state; where an operation needs a
  session, use exact scoped evidence from the original owner or refuse.
- Establish distinct manager-origin browser admission and a reviewed
  sibling scope. Recheck the live manager document, original service
  and listener roles on protected uses, and require independent local
  approval before issuing the grant. The held terminal review is not wired
  into the installed launcher.

The reservation, activation, and paired-acceptor tests exercise transient
local sockets without browser, native service, or engine access. They cover
the kernel transitions, separate roles, bounded accounting and local
cleanup, not browser or host lifecycle acceptance.
### Prepared resident foreground composition

The private combined runtime can serve the paired page from an exact prepared
resident held by the retained workspace lock, without an ordinary Owner
controller socket. It requires an explicitly selected root and verifies that
root on the original authenticated native service before minting the one-use
invitation. Listener and browser ownership remain separate from host review.
Refusal does not switch to Home, start a replacement native owner, or release
the retained workspace. This is an internal callable; the installed launcher
and verified completion of the original resident lifecycle remain separate.

The paired Chat and Original OpenCode view starts with the existing short
one-use invitation and bootstrap deadlines. Only acknowledgement of the exact
manager document in that paired mode moves the admitted application to its
fixed absolute cutoff: thirty seconds for enrollment, sixty seconds for local
read review, and five minutes for an approved read grant. The application does
not renew the invitation, proofs, or host approval, and can disconnect sooner
on grant expiry, owner or browser-role loss, or foreground exit. Legacy
bootstrap-only compositions retain their existing lifetimes.

The retained prepared scope admits native startup only if the exact already
running passive container has positive evidence of an init that handles
`SIGTERM`. It refuses the ordinary bare `sleep` PID 1 before native spawn or
the managed arm. Finalization, after an independently verified native reap,
can send one `TERM` to the immutable original container ID and must verify the
same generation actually stopped and the archive was retained before
releasing the workspace. There is no forced escalation, container migration,
or fallback to ordinary stop in this route. This has not been validated on
external rootless Podman.

# Studio guest chat: disposable in-container provider

`tests/studio_fixture_provider.py` shares the synthetic request and response
contract with the local browser smoke. Its executable mode is a standalone
stdlib-only fixture for a future external managed-chat run. It is not a
production provider, server-discovery mechanism, or host acceptance runner.

## Launch contract

Use the reviewed, clean candidate's exact provider bytes. Record their
SHA-256 with the runner, offline image and native artifact identities.
Verify the staged bytes before execution in the same original synthetic
container as OpenCode. Do not mount the checkout, an existing workspace,
host credentials, or the user's runtime directory. The clean image and
runner must verify network-disabled container creation, including no host
network or published ports; a listener guard is not attestation of those
conditions. Start a fresh provider process for each fixture case, with
isolated Python (`python3 -I -S -B`, no script arguments), a synthetic
working directory, distinct private stdin/stdout pipes and no TTY. The
provider itself checks that `lo` is up and is the only interface.
It has no input files, environment-selected destination, config discovery,
or real credentials.

Use `guest_config()` on the runner's already isolated synthetic native
config. It selects only `127.0.0.1:38971`, the `fixture` provider and the
fixed text-only model, with the same inert bearer marker used by the local
smoke. Maintain the fixture's independent tool/provider/plugin denials and
synthetic-only native state. The only accepted HTTP operation is
`POST /v1/chat/completions` with the fixed model, streaming and the exact
seed (`SYNTHETIC_ses_managed_guest_fixture`) followed by the shared Send
text. Bounded native system text and inert function declarations are
accepted in the request, but the provider never invokes or returns a tool,
reflects input, calls an upstream service, or serves another route. It sends
one canned assistant text event followed by `stop` and `[DONE]`. Request
headers and body are limited to 16 KiB and 128 KiB respectively, read in at
most three seconds; the response write is bounded to one second and both
share the overall 90-second process deadline.

## Exact process evidence and cleanup

- Read one exact JSON-line readiness frame on the original child pipe:
  `{"protocol":"studio-guest-provider-v1","event":"ready","port":38971}`.
  Do not consume a connection with a health probe.
- Only after independent native observations of the expected turn, write
  exactly `FINISH\n` and close stdin. EOF without `FINISH\n` is parent loss,
  not successful completion. Early FINISH, malformed control, unexpected
  traffic and a second observed connection cannot produce confirmation.
- Require exactly one final JSON line followed by strict EOF and a clean
  exit from that same child:
  `{"protocol":"studio-guest-provider-v1","event":"result","status":"complete","requests":1,"completed":1}`.
  Nonzero exit, timeout, lost or malformed output, or an `incomplete` or
  `refused` result is not success. The bounded frames contain counts and
  fixed categories, never prompts, auth material or raw errors.
- The result proves a single accepted connection and a completed socket
  write before admission closed, not delivery, native execution or retained
  history. A later attempted connection after closure is outside the count.
  Independently verify the native queue-acknowledged message ID, text-only
  history, empty inbox and settled execution through the exact original
  owner. Provider success does not authorize drain, sync or stop.
- Use bounded waits for the exact provider worker and relay processes; do
  not silently restart on any possible Send. On uncertainty hold the
  original owner/lock per the managed-Gateway plan, without converting
  provider or client exit to verified lifecycle cleanup. For a disposable
  VM, separately verify it has stopped and been reaped before removing
  only that run's storage. Retain sanitized evidence and report uncertain
  cleanup rather than inferring success.

Focused tests exercise parsing, pipe receipts, a fixed SSE reply, duplicate
refusal and cancellation in an isolated loopback namespace. The actual
offline image, in-container interpreter and `podman exec -i` pipe
compatibility, native wiring to that original owner, and positive external
chat/drain/cleanup results still require the real disposable guest.

The fixture-only `GuestProviderDriver` in `tests/studio_guest_provider_driver.py`
accepts an already-spawned, original `Popen` with unbuffered private pipes
and separately suppressed stderr. Its caller owns source/attempt identity
and must not poll, read, write, reap, or duplicate the child's pipes outside
the driver. In the driver's context, `ready()` verifies the exact frame and
`finish()` calls a trusted Send verifier before writing the sole FINISH.
The verifier and current-scope callback receive an absolute deadline and
must use bounded, original-owner checks. They cannot accept browser input
or the provider receipt as evidence of the Send. A normal context exit
without confirmed FINISH refuses. Exception or cancellation closes the
original control pipe without sending another command and attempts only
bounded local reap, with no signals or replacement child.

`cleanup_confirmed` distinguishes verified local pipe closure and exact
kernel reap from uncertain cleanup. It does not turn a failed receipt into
success or attest to in-container retirement.

## Test-only producer admission

`tests/studio_guest_provider_producer.py` joins the receipt driver to a
fixture-supplied original `GuestOwnerIdentity`, independently pinned provider
SHA-256, and checked stage observation. It has no default callbacks, direct
engine access, staging implementation, or production caller. The caller must
take the digest from the clean candidate's exact tracked provider bytes, not
from the staged file; the adapter also pins the reviewed digest. The observer
must read bounded bytes from an unchanged private regular file at the fixed
guest stage path and return its descriptor-derived identity. Matching bytes
alone do not admit a replacement file.

Before spawn, after handoff, and at the driver's readiness and completion
checks, two observations of the **same host-held owner object** bracket a
guest observation by full container ID. The observation must match the
original `StartedAt`, explicitly show a running, non-paused, non-restarting
container with network mode exactly `none`, and show no configured bindings,
published ports or publish-all. The observer must affirm a credential-free
provider scope from the verified fixture image, mounts, copied auth/config and
effective environment; missing data is not evidence of absence. The fixed
inert provider marker and the separate native control credential are not
authority to forward host or workspace credentials to the provider.

The sole spawn request has the shape below; the trusted spawn callback must
resolve the already verified engine with the same private store selectors as
the observer and must not inherit ambient or forward workspace credentials:

```text
podman exec -i --workdir /tmp/oc-box-studio-guest-provider FULL_CONTAINER_ID \
  /usr/bin/python3 -I -S -B /tmp/oc-box-studio-guest-provider/studio_fixture_provider.py
```

Only the original direct child with distinct unbuffered binary pipes and
separately discarded stderr reaches the driver. Use `with attempt.bind() as
driver:` to give it exclusive I/O and cleanup ownership. The Send witness
receives the pinned owner and its deadline; it must verify the native turn
independently. Each owner/guest check gets at most three seconds and the
spawn request at most five, both within the attempt deadline. Callbacks must
enforce their own I/O deadlines; the adapter rejects late evidence but does
not preempt a callback. An attempted bind is consumed even on refusal. The
external fixture must not construct a fresh attempt to retry a possibly
started provider. A compatible child acquired on rejected handoff is
closed/reaped by the driver without FINISH; if ownership or cleanup cannot be
verified, the adapter reports uncertainty without a signal, re-spawn or
fallback.

The tests use only synthetic owner/inspect/spawn/Send evidence and local
pipe-only child processes. They do not prove the actual host engine and
private store selectors, original owner/stop fence under Podman, guest
network/port/credential isolation, stage confinement or immutability,
interpreter/exec compatibility, or native Send, drain and guest retirement.
Pre/post observations do not make a path-based exec atomic with the stage
check. Those facts still require a separately reviewed disposable-guest
backend and external acceptance; the test doubles are not that backend.
The empty-store preflight neither stages the provider nor supplies these
observations.

## Prepared resident binding (fixture only)

`GuestProviderAttempt.for_prepared()` accepts the exact ready prepared
resident and its original exec custody, on the fixture's held foreground.
It checks the armed run and original native identity around each guest
observation, spends at most one attempt on that resident, and restricts the
spawn plan to the already pinned local engine and its unchanged selectors.
In this binding `/usr/bin/env -i PATH=/usr/bin:/bin` precedes the fixed guest
interpreter. The trusted external observer still must prove the original
run's image, mounts, network `none`, no published ports, no credentials,
and the unchanged, digest-pinned stage; the adapter cannot derive those
facts from an accepted browser request or an engine command line.

`studio_prepared_provider_policy.fixture_content()` reproduces the exact
audited native fixture policy on the prepared supervisor's deny-all
baseline. It preserves the other startup settings and plugin/tool denials,
denies all other providers, and adds only `fixture` with the fixed
`127.0.0.1:38971` endpoint, text-only model and inert marker. The bytes are
independently digest-pinned. The observer must verify that digest from the
exact live native child's launch environment and independently exclude
competing config/auth sources, not hash intended arguments or an on-disk
template. Neither a missing digest nor the ordinary policy's digest
authorizes spawn.

Ordinary prepared starts still deny all providers. For acceptance, the
source-pinned external runner uses
`studio_guest_provider_producer.permit_prepared_provider(retained, ...)`
around **one** `retained.start_prepared_native(...)` on its exact retained
foreground. Supply the reviewed offline image ID, tracked provider SHA-256,
and bounded startup observer. There is no browser request, CLI option, ambient
environment selector, or workspace marker for this opt-in.

The original carrier verifies the full ID, start time, reviewed image,
network `none` and no port publication using its pinned engine. It also checks
the fixture's independent observation of the original private store, clean
image/mounts/config/auth and stage stamp both before the arm and again on the
native-spawn grant. The stamped file must match the tracked provider bytes.
Do not start a provider or leave an observer running at either checkpoint.
The carrier selects one separately digest-pinned built-in loader; it sends the
same prepared scope and uses the same grants, readiness and settlement
protocol. No config, host credential or caller-supplied executable passes
through that protocol. The supervisor checks for a loopback-only guest,
applies the fixed overlay only to its original native child, and verifies that
child's actual launch overlay before readiness.

After readiness, bind `GuestProviderAttempt.for_prepared()` and its driver on
the retained foreground. Their live observer must verify the same stage stamp
and effective native config digest, then the driver can admit the one provider
worker. Keep the driver readiness, independent native Send witness and
completion tied to the same original resident. Close and reap the provider
**before** the prepared history check, which requires the original exclusive
process set. The driver cannot use that history check as its pre-FINISH
native witness.

These are installed startup and fixture admission seams, not evidence that
the disposable run passed. The external runner must provide the observers,
stage, spawn, native witness and browser orchestration. A native queue
acknowledgment is not inference. Production support still needs a separately
reviewed native provider/model and endpoint policy, outbound containment, and
an original-child-only credential contract that excludes browser, relay,
engine, logs, arguments and unrelated processes. This fixture does not unlock
a vault or adopt any production/native credentials.

## Host-side static config prerequisite (unserved)

`web_studio_host_static_config.pin_host_config()` uses the exact held prepared
workspace and an independently reviewed SHA-256 for the staged profile. It
pins the original host directories and the selected profile's file identity
without reading any config values. It refuses known competing config names
in the mounted project root, the private home and any project ancestors mapped
inside that home, and the staged XDG OpenCode config directory. Even a dangling
link or a special file at a competing name refuses; unrelated entries are not
enumerated. The snapshot is foreground-bound, except for the private
[Send choice prerequisite](studio-provider-endpoint.md) on the same retained
resident lease. A failed recheck cannot adopt a new baseline. A copied global
config file is deliberately a refusal, not something this check tries to
merge.

Host-side source parents are not guest parents. The check identifies the
unobserved guest-only ancestors and does not treat them or guest system
policy (including `/etc/opencode`) as absent.

## Guest-side static ancestor prerequisite (unserved)

`web_studio_guest_static_config.pin_guest_ancestors()` is a separate guest
adapter for the ordinary prepared supervisor after its original native-spawn
grant and before any native spawn attempt. It walks the canonical guest
project path from `/` with no-follow directory descriptors. The only allowed
mount crossings are the pinned project and, if on that path, the pinned
private home. In guest-only project parents it refuses even a dangling link
or special file named `opencode.json`, `opencode.jsonc`, `config.json` or
`.opencode`. It never opens those entries or scans their contents.

The adapter keeps a bounded snapshot of directory identity and rechecks the
same paths on the held authority. A failed recheck cannot adopt a new
baseline. This complements the host-visible check and leaves the existing
`/etc/opencode` guard unchanged. Static absence in these named locations is
not atomic with native config loading, and does not verify effective config,
provider/model selection, outbound endpoint containment, or auth custody.
No installed launch, fixture grant, or carrier payload calls either adapter.
The host prerequisite is available only through the separate unserved review;
the guest prerequisite remains independent.

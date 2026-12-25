# Studio: reviewed stock-provider startup

> **Removed:** the installed Studio path was deleted. This page is kept as a
> design record; some of the files and commands it names are gone.

## Approved stock-native direction

Studio keeps the stock OpenCode executable and the existing workspace,
including its project, private home and native history. A conversion requires
explicit approval on the stopped workspace. The launcher prints one one-use
link for the user's existing Brave or Firefox tab. Chat and Original OpenCode
use the same native session and retain their own drafts.

Qualify pairing and live reads on the exact retained owner independently of
Send. The read-only Studio surface needs original native readiness and
selection verification, scoped host read approval and normal retained drain,
history and shutdown checks. Its browser routes do not permit Send, terminal
control or host mutations. Native startup and shutdown can still update
native state; this is a limit on Studio's browser actions.

For the writable path, native OpenCode uses the workspace's ordinary provider
credential policy; credentials may be available inside the container. Review
which provider, plugin and tool restrictions Studio needs to limit the
actions it can initiate. Verify the exact selected project,
root, provider and model on the same authenticated native service at Send
admission. A catalog or config snapshot cannot guarantee future native
configuration. The host-only gateway and per-upstream-request authorization
belong to the separate experiments below.

The installed production input gate still refuses. Separating read-only
admission should not provide a fallback from a refused Send-capable launch.

The synthetic browser provider used by the acceptance fixture currently starts
through ordinary Podman exec. Its loopback listener cannot receive a request
from a placed Terminal owner's private network namespace. The API socket
loan runs in the other direction, to OpenCode. A fixture provider endpoint
also needs to exclude the Terminal shell and ordinary workspace peers; a
fixed synthetic credential and a sibling-local listener do not identify
the exact native caller. Preserve the per-slot Chat and Original Send
checks, provider completion, and exact retirement as separate evidence.

## Separate endpoint experiment

The prepared Studio carrier denies all providers. The unserved
`web_studio_provider_endpoint.py` verifies one **intended** endpoint without
changing that policy. It does not configure a provider or authorize Send.

The endpoint experiment targets `POST https://api.openai.com/v1/chat/completions`,
with the explicit base URL `https://api.openai.com/v1`, the `gpt-4.1-mini` text
model and stock `@opencode/ai/providers/openai-compatible` adapter on the existing
SHA-256-pinned Linux x64 OpenCode 2.4.1 executable. The config declares the
distinct ID `studio-reviewed-openai`: it does not rely on the built-in
`openai` profile, its endpoint, or its auth. The classic Chat Completions
shape is the same adapter contract exercised with the separate disposable
loopback fixture; that fixture's endpoint, inert marker, and startup exception
are not eligible here.

1. **Before native start**, explicit host review of the complete profile and
   exact native artifact must predate comparison with the staged workspace.
   `pin_prestart_review` takes independently approved SHA-256 digests and
   matches the existing held prepared profile's digest and file identity.
   It keeps the original descriptor-backed, host-visible competitor check.
   The one canonical profile permits *no* provider, plugin or tool use. It
   contains no credentials, fallback endpoint, model/variant overrides,
   plugin, remote config, or proxy/redirect options. No alternate bytes,
   unknown fields or ambiguous input are parsed or adopted on refusal.
   This is a private prerequisite verifier, not a local approval UI.
2. **After native start**, original custody must still identify the same
   workspace, container instance, generation and prepared stage. The
   verifier requires independently obtained, bounded native projections of
   the original selected root and scoped provider/model catalogs, not
   projections made from the approved config or from browser input. It
   checks the exact explicit model reference (no variant or model adapter
   override), rechecks the same profile pin, and rechecks the original
   lease. The projections still need the trusted counted-read producer
   described in [provider metadata](studio-provider-metadata.md).

Even when these checks match, the result is `effective-endpoint-unavailable`.
The stock metadata does not report the effective adapter URL or any outbound
authorization. A staged base URL and binary digest cannot exclude inherited
or remote config, injected options, plugin transforms, ambient or persisted
credentials, proxy/TLS behavior, or redirects in the original child. Host-only
checks do not cover guest-only config sources. There is also no supported
enforced exact-egress observer on this path. Before any activation, these
require independent original-child evidence, including enforced destination
containment and credential custody; not a probe request, raw settings read,
or a reuse of the fixture's loopback exception. No URL is fetched, no
policy is applied, and no browser or launcher path consumes this result.

## Separate unserved Send choice prerequisite

Private composition can pass independently approved profile and native
digests to the existing prepared resident producer. It pins the exact
reviewed profile before native start and retains the descriptor-backed
review until that original owner is released. There is no launcher or
browser input for this handoff. No startup policy or fixture overlay changes.

At original pair mint, the already-checked selected-root reply pins an
explicit provider/model reference and its native `created`/`updated`
revision, on the same retained custody, lease, project and directory.
Each Send lane can independently recheck that one binding with its own
already-admitted worker: a fresh native identity read and two root reads
bracketing the bounded provider and model catalog projections. These are
counted, retired original-owner exchanges, not browser-supplied catalogs or
claims about completed reads. A worker rechecks the held host profile before
and after the batch. The stock request must also name the exact reviewed
provider and model in its original body, with no variant or substitute.
First-party Send remains text-only and does not add model fields to its native
body. A changed revision refuses, even if the latest values agree; it never
re-pins a newer root. Native timestamps are observed revisions, not
transactional preconditions or proof that no change occurred between reads.

Both checks run under the existing cross-view active/uncertain Send and
selection-change fences, before a POST can be staged. Even when the choice
matches, the non-fixture resident Send remains refused: there is no endpoint,
egress or credential grant. Any later effect admission would still need to
bind that separate authority at the existing lifecycle admission: before
Chat queues the prompt and before stock marks its request dispatched. The
existing providerless stock seam and
positively retained disposable-fixture lane keep their behavior, and neither
can stand in for the reviewed non-fixture choice. Transcript and original
manager reads/settings do not consume this choice.

The dedicated synthetic cases cover digest and identity binding, competing
sources and override shapes, fixture refusal, and the difference between
matching native selection and a verified endpoint. They are for the frozen
batch, not a live provider, guest or release acceptance claim.

## Private adapter development

The local adapter in `src/oc_box/studio_provider/` and the host HTTPS sender
are unserved. The adapter lowers requests through the pinned stock
OpenAI-compatible protocol and requires an explicitly initialized private
channel. The host sender independently checks the body, always requests
`store: false`, and keeps the credential in the host process. After TLS
setup, it requires the caller to revalidate the already-reserved Send
immediately before writing the POST.

An eligible launch still needs evidence of the exact reviewed module and
dependencies loaded by the original native child, exclusion of native
credential resolution for the adapter alias, and a guest-only connection
authenticated to the original supervisor and child. An adapter call must
match the exact durable user row and reviewed Send after verified native
queue acknowledgment and retirement of the originating request worker.
Both ends of the provider path must retire before checked history begins.
These requirements govern the reviewed provider route; ordinary workspace
network access is outside this route.

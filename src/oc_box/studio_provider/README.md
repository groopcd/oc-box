# Studio private provider transport

This local package is for the reviewed `studio-reviewed-openai/gpt-4.1-mini`
profile on stock OpenCode 2.4.1. It is not staged, installed, or selected by
the current launcher.

The [2.4.1 provider loader][loader] supports an absolute `file://` entrypoint
exporting `model(modelID, settings)`. The adapter uses the published
`@opencode/ai` 2.4.1 OpenAI-compatible package, with only its [route
transport][route] replaced. Request lowering, SSE framing, and model event
decoding remain upstream. The manifest matches [the tagged source][release],
including Effect 4.1.0; it does not install dependencies during a workspace
launch. Importing the package with the exact stock CLI and a positively
verified dependency tree remains to be demonstrated before activation.

## Internal channel

A trusted, in-process bootstrap must call
`installStudioProviderChannel(exchange)` once, on the same module instance
that native loads. The stock package loader does not perform that step.
The [loader awaits entrypoint evaluation][evaluation], so a reviewed local
entrypoint can initialize the channel at module scope and re-export `model`
from the same instance, without opening a socket during import. Without
initialization, `model()` refuses. A config value, environment variable,
default descriptor number, URL, or controller request cannot install it.

`exchange({ context, bodyBytes }, signal)` receives stock-lowered UTF-8 JSON
bytes (up to 128 KiB) and three separate fields: `context.projectID`,
`context.rootSessionID`, and `context.userMessageID`. It returns a promise of
an unlocked `ReadableStream<Uint8Array>` in the native realm, yielding
nonempty byte chunks of the successful HTTP 200 SSE body (up to 1 MiB). The host peer owns
the only key and constructs the fixed HTTPS `POST` to
`https://api.openai.com/v1/chat/completions`. The contract carries no request
URL or raw headers and returns no upstream error body, headers, or redirect.
The host must keep the context on the private channel, independent of the
provider JSON, and enforce its own framing, bounds, deadlines, and grant
before any upstream dispatch.

The [pinned request builder][headers] puts `session.projectID` and `session.id`
in fixed request fields and adds parent headers for a child. The adapter
rejects parent markers, ambiguous field spellings, and missing IDs. It gets
the last user-role item's ID from `LLMRequest.messages` before the wire
protocol discards it. [Native history conversion][messages] copies the stored
user ID. Native [title][title], [compaction][summary], and [generation][generate]
append user-role items with no ID; the adapter refuses them even if an earlier
item has an ID. These checks are a projection, not proof of a real user row:
native also projects synthetic, location, shell, skill, and some checkpoint
rows as user-role messages. An ID never substitutes for the host's exact
durable user-row and original Send checks.

The signal covers the one exchange through stream exit. Aborting it does
not give the adapter physical pipe custody or authorize another connection
or attempt; it lets the channel owner handle the outstanding exchange.
Delivering the final SSE bytes is permitted only after the channel owner has
verified completion of the original response. OpenCode can stop reading at
`[DONE]`, so neither the native parser nor this adapter can independently
observe the pipe's final framing. The adapter will not reuse a prepared
request, close pipe descriptors, or fall back to another transport. Its
fixed local retry advisory is for the 2.4.1 parser; the host grant remains
the authority against replay.

## Activation requirements

- Verify the actual module, its pinned dependencies, and the same private
  channel on the original prepared child. The `file://` entrypoint is
  supported, but the provider loader accepts neither a verified descriptor
  nor a digest. The path must stay bound to the reviewed bytes through lazy
  evaluation. The manifest's version pins do not establish which modules
  Bun resolves.
- Verify that the exact provider alias has no active native credential or
  integration connection **before** resolution. The [native resolver][auth]
  looks up the effective integration ID before loading the package. A
  [persisted inactive row][connection] can still be selected. An empty
  connection result is a point observation; it must hold through resolution.
  Rejecting an `apiKey` passed to `model()` cannot undo native resolution or
  an OAuth refresh.
- Prove which native request the browser Send authorized. The [native session
  path][requests] can use the same provider for a primary turn, title,
  compaction, and transient generation. The route transport does not receive
  the SDK hook's request kind or an unforgeable Send grant. Keep the host
  grant closed until it can compare the projected IDs with the original
  owner, exact selected root, project, durable user row, and one admitted
  Send, with auxiliary and replay refusal independently established. The
  dispatch grant would follow exact browser worker retirement as well as a
  checked inbox acknowledgment. A matching stock acknowledgment alone does
  not establish a fresh durable row; a continuation or native retry can
  have the same projected IDs.

This package governs the reviewed provider route only. It does not isolate
the native process, its tools, or ordinary workspace networking.

[release]: https://github.com/anomalyco/opencode/releases/tag/v2.4.1
[loader]: https://github.com/anomalyco/opencode/blob/6f0514052a3c859894ad01bb14cc14dda1e44b96/packages/core/src/provider.ts#L196-L225
[evaluation]: https://github.com/anomalyco/opencode/blob/6f0514052a3c859894ad01bb14cc14dda1e44b96/packages/core/src/provider.ts#L531-L552
[route]: https://github.com/anomalyco/opencode/blob/6f0514052a3c859894ad01bb14cc14dda1e44b96/packages/ai/src/route/client.ts#L383-L414
[auth]: https://github.com/anomalyco/opencode/blob/6f0514052a3c859894ad01bb14cc14dda1e44b96/packages/core/src/model-resolver.ts#L488-L509
[connection]: https://github.com/anomalyco/opencode/blob/6f0514052a3c859894ad01bb14cc14dda1e44b96/packages/core/src/integration.ts#L687-L715
[requests]: https://github.com/anomalyco/opencode/blob/6f0514052a3c859894ad01bb14cc14dda1e44b96/packages/core/src/session/model-request.ts#L255-L276
[headers]: https://github.com/anomalyco/opencode/blob/6f0514052a3c859894ad01bb14cc14dda1e44b96/packages/core/src/session/model-request.ts#L320-L346
[messages]: https://github.com/anomalyco/opencode/blob/6f0514052a3c859894ad01bb14cc14dda1e44b96/packages/core/src/session/runner/to-llm-message.ts#L245-L310
[title]: https://github.com/anomalyco/opencode/blob/6f0514052a3c859894ad01bb14cc14dda1e44b96/packages/core/src/session/title.ts#L74-L83
[summary]: https://github.com/anomalyco/opencode/blob/6f0514052a3c859894ad01bb14cc14dda1e44b96/packages/core/src/session/compaction.ts#L485-L502
[generate]: https://github.com/anomalyco/opencode/blob/6f0514052a3c859894ad01bb14cc14dda1e44b96/packages/core/src/session/generate.ts#L56-L73

import assert from "node:assert/strict";
import test from "node:test";
import { AIError, LanguageModel, ai } from "@opencode/ai/effect";
import { LLMClient, RequestExecutor } from "@opencode/ai/route";
import { Effect, Layer } from "effect";
import { installStudioProviderChannel, model } from "./provider.mjs";

const id = "gpt-4.1-mini";
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const client = LLMClient.layer.pipe(Layer.provide(Layer.succeed(RequestExecutor.Service, {
  execute() { assert.fail("the native HTTP executor must not run"); },
})));

function sse(text) {
  return new ReadableStream({
    start(controller) {
      controller.enqueue(encoder.encode(text));
      controller.close();
    },
  });
}

function completion(delta, reason) {
  return `data: ${JSON.stringify({ choices: [{ index: 0, delta, finish_reason: reason }] })}\n\n`;
}

function generate(request, options) {
  return Effect.runPromise(LLMClient.generate(ai.request(request), options).pipe(
    Effect.result,
    Effect.provide(client),
  ));
}

test("the reviewed route uses only the explicitly installed private channel", async () => {
  assert.throws(() => model(id, {}), /private Studio provider channel is unavailable/);
  assert.throws(() => installStudioProviderChannel(null), /channel is unavailable/);

  const exchanges = [];
  let answer = () => sse(
    completion({ role: "assistant", content: "Synthetic answer" }, null) +
    completion({}, "stop") + "data: [DONE]\n\n",
  );
  installStudioProviderChannel(async ({ context, bodyBytes }, signal) => {
    assert.ok(bodyBytes instanceof Uint8Array);
    assert.ok(signal instanceof AbortSignal && !signal.aborted);
    exchanges.push({ context, json: decoder.decode(bodyBytes) });
    return answer();
  });
  assert.throws(() => installStudioProviderChannel(async () => sse("")), /channel is unavailable/);
  assert.throws(() => model("other", {}), /outside the reviewed profile/);
  assert.throws(() => model(id, { apiKey: "synthetic-marker" }), /outside the reviewed profile/);
  assert.throws(() => model(id, { baseURL: "https://example.invalid/v1" }), /outside the reviewed profile/);

  const selected = model(id, { apiKey: false, headers: undefined, body: undefined });
  const messages = [{ role: "user", id: "msg_synthetic_user", content: "Synthetic input" }];
  const request = {
    model: selected,
    messages,
    maxTokens: 64,
    headers: {
      "x-opencode-project": "synthetic-project",
      "x-opencode-session-id": "ses_synthetic_root",
      authorization: "synthetic-header-never-forwarded",
    },
  };
  const success = await generate(request);
  assert.equal(success._tag, "Success");
  assert.equal(success.success.text, "Synthetic answer");
  assert.equal(exchanges.length, 1);
  assert.deepEqual(exchanges[0].context, {
    projectID: "synthetic-project",
    rootSessionID: "ses_synthetic_root",
    userMessageID: "msg_synthetic_user",
  });
  const body = JSON.parse(exchanges[0].json);
  assert.equal(body.model, id);
  assert.deepEqual(body.messages, [{ role: "user", content: "Synthetic input" }]);
  assert.equal(body.max_completion_tokens, 64);
  assert.equal(body.stream, true);
  assert.equal(body.store, false);
  assert.doesNotMatch(exchanges[0].json, /synthetic-header-never-forwarded|msg_synthetic_user/);

  const rerouted = LanguageModel.update(selected, {
    route: selected.route.with({ endpoint: { baseURL: "https://example.invalid/v1" } }),
  });
  const refused = await Promise.all([
    generate({ ...request, model: rerouted }),
    generate({ ...request, fetch: () => assert.fail("per-request fetch must not run") }),
    generate({ ...request, http: { body: { model: "other" } } }),
    generate({ ...request, messages: [{ ...messages[0], content: "x".repeat(128 * 1024) }] }),
    generate({ ...request, messages: [...messages, { role: "user", content: "Synthetic summary instruction" }] }),
    generate({ ...request, headers: { ...request.headers, "x-parent-session-id": "ses_synthetic_parent" } }),
    generate(request, { http: () => assert.fail("HTTP middleware must not run") }),
  ]);
  for (const result of refused) {
    assert.equal(result._tag, "Failure");
    assert.equal(result.failure.reason._tag, "InvalidRequest");
  }
  assert.equal(exchanges.length, 1);

  answer = () => sse(completion({ content: "Unfinished" }, null));
  const truncated = await generate(request);
  assert.equal(truncated._tag, "Failure");
  assert.ok(truncated.failure instanceof AIError);
  assert.equal(truncated.failure.isRetryable, false);
  assert.equal(exchanges.length, 2);

  answer = () => { throw new Error("raw channel failure"); };
  const failed = await generate(request);
  assert.equal(failed._tag, "Failure");
  assert.equal(failed.failure.isRetryable, false);
  assert.doesNotMatch(failed.failure.message, /raw channel failure/);
  assert.equal(exchanges.length, 3);
});

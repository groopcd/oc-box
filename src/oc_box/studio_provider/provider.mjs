import { AIError, HttpContext, InvalidProviderOutputError, InvalidRequestError } from "@opencode/ai/effect";
import { model as openAICompatibleModel } from "@opencode/ai/providers/openai-compatible";
import { Auth, Framing } from "@opencode/ai/route";
import { Effect, Stream } from "effect";

const providerID = "studio-reviewed-openai";
const modelID = "gpt-4.1-mini";
const baseURL = "https://api.openai.com/v1";
const completionPath = "/chat/completions";
const requestLimit = 128 * 1024;
const responseLimit = 1024 * 1024;
const outputTokenLimit = 2000;
const encoder = new TextEncoder();
const settingNames = new Set(["apiKey", "baseURL", "provider", "headers", "body"]);
const projectHeader = "x-opencode-project";
const sessionHeader = "x-opencode-session-id";
const parentHeaders = new Set(["x-opencode-parent-session-id", "x-parent-session-id"]);
const projectPattern = /^[A-Za-z0-9_-]{1,128}$/u;
const sessionPattern = /^ses[A-Za-z0-9_-]{1,125}$/u;
const userMessagePattern = /^msg_[A-Za-z0-9_-]{1,124}$/u;
const messageRoles = new Set(["system", "user", "assistant"]);
const bodyFields = new Set([
  "model", "messages", "stream", "stream_options", "store",
  "max_completion_tokens", "temperature", "top_p",
]);
const unavailable = "The private Studio provider channel is unavailable.";
let transport;

function requestRefused() {
  return new AIError({
    reason: new InvalidRequestError({ message: "The Studio provider request is outside the reviewed profile." }),
  });
}

function exchangeUnconfirmed() {
  return new AIError({
    reason: new InvalidProviderOutputError({ message: "The Studio provider exchange could not be verified." }),
  });
}

function reviewedSettings(settings) {
  return settings !== null && typeof settings === "object" && !Array.isArray(settings) &&
    Reflect.ownKeys(settings).every((key) => settingNames.has(key)) &&
    (settings.apiKey === undefined || settings.apiKey === false) &&
    (settings.baseURL === undefined || settings.baseURL === baseURL) &&
    (settings.provider === undefined || settings.provider === providerID) &&
    settings.headers === undefined && settings.body === undefined;
}

function reviewedMessage(message) {
  return messageRoles.has(message.role) && typeof message.content === "string" &&
    Object.keys(message).every((key) => key === "role" || key === "content");
}

function requestContext(request) {
  const headers = request.headers ?? {};
  const projectID = headers[projectHeader];
  const rootSessionID = headers[sessionHeader];
  // Inspect the last user-role item even when it has no ID: an earlier
  // durable ID cannot authorize a later synthetic title or summary prompt.
  const userMessageID = request.messages.findLast((message) => message.role === "user")?.id;
  const ambiguous = Object.keys(headers).some((name) => {
    const lower = name.toLowerCase();
    return parentHeaders.has(lower) ||
      (name !== lower && (lower === projectHeader || lower === sessionHeader));
  });
  if (ambiguous || !Object.hasOwn(headers, projectHeader) || !Object.hasOwn(headers, sessionHeader) ||
      typeof projectID !== "string" || !projectPattern.test(projectID) ||
      typeof rootSessionID !== "string" || !sessionPattern.test(rootSessionID) ||
      typeof userMessageID !== "string" || !userMessagePattern.test(userMessageID)) {
    throw requestRefused();
  }
  // This is a projection from the request, not proof of durable user type
  // or Send causality. Native also projects some non-user rows as role=user.
  return Object.freeze({ projectID, rootSessionID, userMessageID });
}

function encodeRequest(input) {
  const { auth, body, endpoint, request } = input;
  const http = request.http;
  if (auth !== Auth.none || endpoint.baseURL !== baseURL || endpoint.path !== completionPath ||
      endpoint.query !== undefined || http?.query !== undefined || http?.body !== undefined ||
      http?.tls !== undefined || (http?.encoding !== undefined && http.encoding !== "none") ||
      request.fetch !== undefined || input.middleware !== undefined || input.webSocket !== undefined ||
      request.model.provider !== providerID || request.model.id !== modelID ||
      body.model !== modelID || body.stream !== true || body.store !== false ||
      !Object.entries(body).every(([key, value]) => value === undefined || bodyFields.has(key)) ||
      !Array.isArray(body.messages) || body.messages.length === 0 || !body.messages.every(reviewedMessage)) {
    throw requestRefused();
  }
  const tokens = body.max_completion_tokens;
  if (tokens !== undefined && (!Number.isSafeInteger(tokens) || tokens < 1 || tokens > outputTokenLimit)) {
    throw requestRefused();
  }
  const context = requestContext(request);
  const json = input.encodeBody(body);
  if (json.length === 0 || json.length > requestLimit) throw requestRefused();
  const bodyBytes = encoder.encode(json);
  if (bodyBytes.byteLength > requestLimit) throw requestRefused();
  return Object.freeze({ context, bodyBytes });
}

// The supplied response reader is borrowed, not the underlying pipe. The
// channel owns the physical I/O, even on cancellation or uncertain delivery.
function responseFrames(response) {
  const bytes = Stream.fromReadableStream({
    evaluate: () => response,
    onError: exchangeUnconfirmed,
    releaseLockOnEnd: true,
  }).pipe(Stream.mapAccumEffect(() => 0, (total, chunk) => {
    if (!(chunk instanceof Uint8Array) || chunk.byteLength === 0 ||
        chunk.byteLength > responseLimit - total) {
      return Effect.fail(exchangeUnconfirmed());
    }
    return Effect.succeed([total + chunk.byteLength, [chunk]]);
  }));
  return Framing.sseWithDone.frame(bytes);
}

/**
 * Internal same-module bootstrap only. `exchange({ context, bodyBytes }, signal)`
 * must use the original authorized pipe and return a successful HTTP 200 SSE byte stream.
 * The callback owns authorization, deadlines, cancellation, and pipe custody.
 */
export function installStudioProviderChannel(exchange) {
  if (transport !== undefined || typeof exchange !== "function") throw new Error(unavailable);
  const preparedRequests = new WeakMap();
  transport = Object.freeze({
    id: "oc-box-studio-private-pipe",
    prepare(input) {
      return Effect.try({
        try: () => {
          const request = encodeRequest(input);
          const ticket = Object.freeze({});
          preparedRequests.set(ticket, request);
          return ticket;
        },
        catch: requestRefused,
      });
    },
    execute(ticket) {
      return Effect.gen(function* () {
        const request = preparedRequests.get(ticket);
        if (request === undefined) return yield* Effect.fail(requestRefused());
        preparedRequests.delete(ticket);

        const lifetime = new AbortController();
        yield* Effect.addFinalizer(() => Effect.sync(() => lifetime.abort()));
        const response = yield* Effect.tryPromise({
          try: (startSignal) => exchange(request, AbortSignal.any([startSignal, lifetime.signal])),
          catch: exchangeUnconfirmed,
        });
        if (!(response instanceof ReadableStream) || response.locked) {
          return yield* Effect.fail(exchangeUnconfirmed());
        }
        return {
          frames: responseFrames(response),
          // Pinned native uses this local advisory when its parser classifies
          // an incomplete stream or provider event. No upstream headers pass.
          http: new HttpContext({
            url: baseURL + completionPath,
            status: 200,
            headers: { "x-should-retry": "false" },
          }),
        };
      });
    },
  });
}

// OpenCode 2.4.1's local provider-package entrypoint.
export function model(id, settings) {
  if (transport === undefined) throw new Error(unavailable);
  if (id !== modelID || !reviewedSettings(settings)) {
    throw new Error("The Studio provider model or settings are outside the reviewed profile.");
  }
  const stock = openAICompatibleModel(modelID, { provider: providerID, baseURL, apiKey: false });
  return stock.route.with({ transport }).model({
    id: modelID,
    capabilities: { tools: { supported: false }, store: true },
  });
}

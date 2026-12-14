// Fixed asset for the unified manager: /oc-box/studio/web_manager_settings_panel.mjs.
// Load before enrollment. Prepare with the original document's key and slot,
// then call checkAvailability once from the explicit panel discovery gesture.
// Only its authenticated host-arm response can make show() reveal anything.
const manager = /^https?:\/\/manager\.[0-9a-f]{32}\.localhost:[1-9][0-9]{0,4}$/u;
const word32 = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/u;
const hmac256 = { name: "HMAC", hash: "SHA-256" };
const prefix = "/oc-box/studio/settings/";
const domain = "oc-box/studio-manager/settings-";
const timeout = 8000;
const statusLifetime = 45000;
const prepared = new WeakSet();
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

// Wire order: host_drop, host_clipboard, host_clipboard_symlinks,
// host_file_open, image_preview. '-' omits a field; it is not false.
const labels = ["Host file drops", "Host clipboard import", "Follow clipboard file links",
  "Open files on the host", "Native image preview"];
const refused = "The proposal was refused or could not be verified. No host review was requested by this exchange.";
const unknown = "The review request could not be verified. The outcome is unknown; check on the host.";
const unknownStatus = "No verified Settings result is available. Check on the host; do not resend the proposal.";
const results = new Map([
  ["p", "No completed Settings result yet. Finish the review on the host and check again."],
  ["s", "Workspace preferences were saved and verified for future clients."],
  ["n", "The host did not admit this Settings save."],
  ["u", "The Settings save could not be verified. Check on the host; do not resend the proposal."],
]);
const unavailable = () => new TypeError("Workspace Settings proposals are unavailable.");

function decode(window, value) {
  if (typeof value !== "string" || word32.exec(value)?.[0] !== value) throw unavailable();
  return Uint8Array.from(window.atob(value.replaceAll("-", "+").replaceAll("_", "/") + "="),
    byte => byte.charCodeAt(0));
}

function encode(window, bytes) {
  return window.btoa(String.fromCharCode(...bytes)).replaceAll("+", "-")
    .replaceAll("/", "_").replace(/=$/u, "");
}

function input(stage, choices, nonce) {
  const head = encoder.encode(`${domain}${stage}/v1\0${choices}`);
  const bytes = new Uint8Array(head.length + nonce.length);
  bytes.set(head);
  bytes.set(nonce, head.length);
  return bytes;
}

function checkedReply(response, url, status) {
  const headers = response.headers;
  if (response.status !== status || response.type !== "basic" ||
      response.redirected || response.url !== url ||
      headers.get("cache-control") !== "no-store" || headers.has("content-encoding")) throw unavailable();
  return headers;
}

async function fixedReply(response, url, check, size = 43) {
  const headers = checkedReply(response, url, 200);
  if (headers.get("content-type") !== "text/plain" ||
      headers.get("content-length") !== String(size) ||
      headers.get("x-content-type-options") !== "nosniff" || !response.body) throw unavailable();
  const reader = response.body.getReader();
  const raw = new Uint8Array(size);
  let length = 0, ended = false;
  try {
    for (;;) {
      check();
      const { done, value } = await reader.read();
      check();
      if (done) {
        ended = true;
        if (length !== raw.length) throw unavailable();
        return decoder.decode(raw);
      }
      if (!value.byteLength || value.byteLength > raw.length - length) throw unavailable();
      raw.set(value, length);
      length += value.byteLength;
    }
  } finally {
    if (!ended) void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

/**
 * Prepare one inert Settings pane. The caller schedules the dedicated arm
 * check; this closure validates it independently of the read-panel result.
 * No generic signer, browser approval, outcome polling, or host cancel.
 */
export async function prepareManagerSettingsProposal(mount, { enrollmentKey, slot } = {}) {
  const document = mount?.ownerDocument;
  const window = document?.defaultView;
  const origin = window?.location?.origin;
  const parent = mount?.parentNode;
  const worker = window?.navigator?.serviceWorker;
  let closed = false, shown = false, fenced = false, pending = null, key = null, receipt = null;
  let armCheck = null, armChecked = false, armed = false;
  const sameDocument = () => !closed && window.top === window && window.document === document &&
    window.location.href === `${origin}/studio` && mount.ownerDocument === document &&
    mount.isConnected && mount.parentNode === parent && !worker?.controller;
  if (window?.isSecureContext !== true || typeof origin !== "string" || manager.exec(origin)?.[0] !== origin ||
      !parent || mount.localName !== "div" || mount.hasChildNodes() ||
      prepared.has(document) || !sameDocument() || typeof window.CryptoKey !== "function" ||
      !(enrollmentKey instanceof window.CryptoKey) || enrollmentKey.extractable ||
      enrollmentKey.type !== "secret" || enrollmentKey.algorithm.name !== "HMAC" ||
      enrollmentKey.algorithm.hash?.name !== "SHA-256" || enrollmentKey.algorithm.length !== 256 ||
      enrollmentKey.usages.length !== 1 || enrollmentKey.usages[0] !== "sign") throw unavailable();

  const slotBytes = decode(window, slot);
  prepared.add(document);
  const subtle = window.crypto.subtle;
  const fetch = window.fetch.bind(window);
  const postSettings = (stage, body, signal) => fetch(origin + prefix + stage, {
    method: "POST", mode: "same-origin", credentials: "omit", redirect: "error",
    cache: "no-store", referrerPolicy: "origin", signal,
    ...(body === undefined ? {} : { body, headers: { "Content-Type": "application/x-www-form-urlencoded" } }),
  });
  const element = (tag, text) => {
    const node = document.createElement(tag);
    if (text) node.textContent = text;
    return node;
  };
  const panel = element("section");
  panel.append(element("h2", "Settings"), element("p",
    "Propose preferences for future workspace clients. Saved values are not shown. Leave unchanged does not change a preference."));
  const fields = element("fieldset");
  fields.append(element("legend", "Workspace preferences"));
  const selects = labels.map(label => {
    const row = element("label");
    row.className = "workspace-manager-field";
    const select = element("select");
    for (const [value, text] of [["-", "Leave unchanged"], ["1", "Turn on"], ["0", "Turn off"]]) {
      const option = element("option", text);
      option.value = value;
      select.append(option);
    }
    select.value = "-";
    row.append(element("span", label), select);
    fields.append(row);
    return select;
  });
  const submit = element("button", "Request host review");
  submit.type = "button";
  submit.className = "workspace-action";
  const status = element("button", "Check save status");
  status.type = "button";
  status.className = "workspace-action";
  const notice = element("p", "No changes proposed.");
  notice.setAttribute("role", "status");
  fields.append(submit);
  panel.append(fields, status, notice);
  const sync = () => {
    fields.disabled = submit.disabled = pending !== null || fenced;
    status.hidden = receipt === null;
    status.disabled = pending !== null || status.hidden;
  };
  sync();

  function hide() {
    shown = false;
    if (pending) {
      pending.suspended = true;
      pending.controller.abort();
      notice.textContent = pending.checking ? unknownStatus : pending.continued ? unknown :
        "Stopped waiting before requesting host review.";
    }
    if (mount.contains(panel)) mount.replaceChildren();
  }

  function destroy() {
    if (closed) return;
    closed = true;
    key = null;
    receipt = null;
    armed = false;
    armCheck?.abort();
    hide();
    window.removeEventListener("pagehide", destroy);
    worker?.removeEventListener("controllerchange", destroy);
  }

  async function checkAvailability() {
    if (!sameDocument() || !key || armChecked) return false;
    armChecked = true;
    const controller = armCheck = new AbortController();
    const deadline = window.performance.now() + timeout;
    const timer = window.setTimeout(() => controller.abort(), timeout);
    const check = () => {
      if (!sameDocument() || !key || controller.signal.aborted ||
          window.performance.now() >= deadline) throw unavailable();
    };
    try {
      const nonce = window.crypto.getRandomValues(new Uint8Array(32));
      const proof = new Uint8Array(await subtle.sign("HMAC", key, input("availability-request", "", nonce)));
      check();
      const response = await postSettings("availability",
        `challenge=${encode(window, nonce)}&proof=${encode(window, proof)}`, controller.signal);
      check();
      const tag = decode(window, await fixedReply(response, origin + prefix + "availability", check));
      const verified = await subtle.verify("HMAC", key, tag, input("availability-armed", "", nonce));
      check();
      armed = verified === true;
      return armed;
    } catch {
      controller.abort();
      return false;
    } finally {
      window.clearTimeout(timer);
      armCheck = null;
    }
  }

  async function propose(event) {
    if (event.isTrusted !== true || !armed || !shown || pending || fenced || !key) return;
    if (!sameDocument() || !mount.contains(panel)) { destroy(); return; }
    const values = selects.map(select => select.value);
    if (values.some(value => value !== "-" && value !== "0" && value !== "1")) {
      notice.textContent = "Choose an available setting option; no request was sent.";
      return;
    }
    const choices = values.join("");
    if (choices === "-----") {
      notice.textContent = "No changes selected; no request was sent.";
      return;
    }
    const ticket = { controller: new AbortController(), continued: false, suspended: false };
    const { controller } = ticket;
    const deadline = window.performance.now() + timeout;
    const timer = window.setTimeout(() => controller.abort(), timeout);
    pending = ticket;
    sync();
    const presented = () => !ticket.suspended && shown && sameDocument() &&
      pending === ticket && mount.contains(panel);
    const check = () => {
      if (!presented() || controller.signal.aborted || window.performance.now() >= deadline) throw unavailable();
    };
    async function post(stage, body) {
      check();
      const url = origin + prefix + stage;
      const response = await postSettings(stage, body, controller.signal);
      check();
      return stage === "continue" ? checkedReply(response, url, 204) : fixedReply(response, url, check);
    }
    async function proof(stage, challenge) {
      check();
      const signature = new Uint8Array(await subtle.sign("HMAC", key,
        input(stage, choices + "\0", decode(window, challenge))));
      check();
      return `choices=${choices}&challenge=${challenge}&proof=${encode(window, signature)}`;
    }
    try {
      notice.textContent = "Requesting a Settings challenge…";
      const first = await post("challenge");
      notice.textContent = "Verifying the Settings proposal…";
      const follow = await post("propose", await proof("propose", first));
      const body = await proof("continue", follow);
      check();
      notice.textContent = "Waiting for host acknowledgement…";
      receipt = { nonce: decode(window, follow), deadline: window.performance.now() + statusLifetime };
      ticket.continued = fenced = true;
      const headers = await post("continue", body);
      if (headers.has("content-type") || headers.has("content-length")) throw unavailable();
      check();
      notice.textContent = "Request acknowledged. Continue on the host for independent review. This does not confirm a save.";
    } catch {
      controller.abort();
      if (presented()) notice.textContent = ticket.continued ? unknown : refused;
    } finally {
      window.clearTimeout(timer);
      pending = null;
      if (!closed) sync();
    }
  }

  async function checkStatus(event) {
    if (event.isTrusted !== true || !armed || !shown || pending || !receipt || !key) return;
    if (!sameDocument() || !mount.contains(panel)) { destroy(); return; }
    const operation = receipt;
    const deadline = Math.min(operation.deadline, window.performance.now() + timeout);
    if (window.performance.now() >= deadline) {
      receipt = null;
      notice.textContent = unknownStatus;
      sync();
      return;
    }
    const controller = new AbortController();
    const ticket = pending = { controller, checking: true, suspended: false };
    const timer = window.setTimeout(() => controller.abort(), deadline - window.performance.now());
    sync();
    const presented = () => !ticket.suspended && shown && sameDocument() &&
      pending === ticket && mount.contains(panel);
    const check = () => {
      if (!presented() || receipt !== operation || controller.signal.aborted ||
          window.performance.now() >= deadline) throw unavailable();
    };
    try {
      const nonce = window.crypto.getRandomValues(new Uint8Array(32));
      const binding = new Uint8Array(64);
      binding.set(operation.nonce);
      binding.set(nonce, 32);
      const proof = new Uint8Array(await subtle.sign("HMAC", key, input("status-request", "", binding)));
      check();
      const response = await postSettings("status",
        `challenge=${encode(window, nonce)}&proof=${encode(window, proof)}`, controller.signal);
      check();
      const reply = await fixedReply(response, origin + prefix + "status", check, 44);
      const code = reply[0];
      if (!results.has(code) || await subtle.verify("HMAC", key,
        decode(window, reply.slice(1)), input("status-result", code, binding)) !== true) throw unavailable();
      check();
      notice.textContent = results.get(code);
      if (code !== "p") receipt = null;
    } catch {
      controller.abort();
      if (presented()) notice.textContent = unknownStatus;
    } finally {
      window.clearTimeout(timer);
      pending = null;
      if (!closed) sync();
    }
  }

  window.addEventListener("pagehide", destroy, { once: true });
  worker?.addEventListener("controllerchange", destroy, { once: true });
  try {
    const derived = new Uint8Array(await subtle.sign("HMAC", enrollmentKey, input("key", "", slotBytes)));
    enrollmentKey = null;
    try {
      if (!sameDocument()) throw unavailable();
      key = await subtle.importKey("raw", derived, hmac256, false, ["sign", "verify"]);
    } finally { derived.fill(0); }
    if (!sameDocument()) throw unavailable();
    submit.addEventListener("click", event => { void propose(event); });
    status.addEventListener("click", event => { void checkStatus(event); });
  } catch {
    destroy();
    throw unavailable();
  }
  return Object.freeze({
    show() {
      if (!sameDocument()) { destroy(); return false; }
      if (!armed) return false;
      if (!shown) {
        shown = true;
        mount.replaceChildren(panel);
      }
      return true;
    },
    hide,
    destroy,
    checkAvailability,
  });
}

// The isolated control view supplies the grant and owns authorization and transport.
// Keep these choices aligned with Operation in web_manager_operations.py.
const panelActions = {
  settings: [["save-workspace-preferences", "Save workspace preferences"]],
  sessions: [
    ["session-archive", "Archive session"],
    ["session-unarchive", "Unarchive session"],
    ["session-delete-tree", "Delete session tree"],
  ],
  storage: [["workspace-purge", "Purge workspace resources"]],
  backups: [
    ["workspace-backup", "Back up workspace"],
    ["workspace-inspect", "Inspect workspace archive"],
    ["workspace-restore", "Restore workspace"],
    ["session-backup", "Back up sessions"],
    ["session-inspect", "Inspect session archive"],
    ["session-restore", "Restore sessions"],
  ],
};
const labels = new Map(Object.values(panelActions).flat());
const stateCopy = {
  "waiting-local-review": "Waiting for local host review.",
  reviewing: "Local host review is in progress.",
  "host-handoff": "The host approved a handoff, not completion. Studio will disconnect; check the host terminal for the final result.",
  cancelled: "The host confirmed cancellation before dispatch.",
  expired: "The local review expired before dispatch.",
  running: "Running on the host. Cancellation cannot stop work after dispatch.",
  refused: "The host refused the operation; no mutation was admitted.",
  "reviewed-not-dispatched": "The host reviewed the plan. No writer ran; the original workspace has not completed a verified finalized stop.",
  completed: "The host verified completion.",
  failed: "The host reported failure. Partial changes may remain; check on the host.",
  uncertain: "The host could not verify completion or cleanup. Check on the host before requesting more work.",
};
const stageCopy = {
  preparing: "Preparing",
  applying: "Applying",
  verifying: "Verifying",
  cleanup: "Cleaning up",
};
const busyCopy = {
  request: "Sending request for local host review…",
  status: "Checking host status…",
  cancel: "Asking the host to cancel before dispatch…",
};
const pendingReview = state => state === "waiting-local-review" || state === "reviewing";
const needsReceipt = state => pendingReview(state) || state === "running";
const mounted = new WeakSet();
const archiveWriter = kind => kind === "workspace-backup" || kind === "workspace-restore" || kind === "session-backup";

function dataValue(record, key) {
  const field = Object.getOwnPropertyDescriptor(record, key);
  if (!field?.enumerable || !Object.hasOwn(field, "value")) throw new TypeError();
  return field.value;
}

function checkedGrant(operations) {
  if (!Array.isArray(operations) || operations.length > labels.size ||
      Reflect.ownKeys(operations).length !== operations.length + 1) {
    throw new TypeError("Invalid manager operation grant.");
  }
  const grant = new Set();
  for (let i = 0; i < operations.length; i++) {
    const operation = dataValue(operations, String(i));
    if (!labels.has(operation) || grant.has(operation)) throw new TypeError("Invalid manager operation grant.");
    grant.add(operation);
  }
  return grant;
}

function checkedReceipt(value) {
  if (typeof value !== "string" || value.length !== 48 || /[^0-9a-f]/u.test(value)) throw new TypeError();
  return value;
}

function checkedStatus(raw, kind, previous) {
  if (!raw || typeof raw !== "object") throw new TypeError();
  const proto = Object.getPrototypeOf(raw);
  if ((proto !== Object.prototype && proto !== null) || Reflect.ownKeys(raw).length !== 2) throw new TypeError();
  const state = dataValue(raw, "state");
  const stage = dataValue(raw, "stage");
  if (typeof state !== "string" || !Object.hasOwn(stateCopy, state) ||
      (stage !== null && (typeof stage !== "string" || !Object.hasOwn(stageCopy, stage)))) throw new TypeError();
  if ((pendingReview(state) && kind === "cancel") ||
      ((pendingReview(state) || state === "cancelled" || state === "expired") && stage !== null) ||
      (previous === "reviewing" && state === "waiting-local-review") ||
      (previous === "running" && (pendingReview(state) || state === "cancelled" || state === "expired"))) {
    throw new TypeError();
  }
  return { state, stage };
}

function element(document, tag, className = "", copy = "") {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (copy) node.textContent = copy;
  return node;
}

function button(document, label, action) {
  const node = element(document, "button", "workspace-action", label);
  node.type = "button";
  node.addEventListener("click", event => {
    if (event.isTrusted === true && !node.disabled && !node.hidden) action();
  });
  return node;
}

/**
 * Mount once in a dedicated empty div in the isolated manager. `operations` is
 * the exact granted array of Operation strings. The caller supplies three
 * already-authorized same-origin functions:
 *
 * - request(operation, {signal}) -> receipt string, or null for a verified
 *   non-allocation. An unverified response/transport failure must reject.
 * - status(receipt, {signal}), cancel(receipt, {signal}) -> {state, stage}
 *   (stage is a closed string or null), or null if unavailable. `cancel` must
 *   return the actual coordinator state, not an optimistic acknowledgement.
 *
 * The adapter owns I/O bounds, timeout/settlement, scope and transport
 * retirement. The browser never supplies target or approval information.
 * Status checks are manual; one receipt and one proposal adapter call are
 * tracked at a time. An optional archive result receiver waits independently
 * of those calls. Neither opening a panel nor leaving it makes an adapter call.
 *
 * Use show("settings"|"sessions"|"storage"|"backups"|null) for view changes and
 * destroy() on unmount or scope loss. A view change aborts an in-flight call
 * and discards its result, but retains an already acknowledged receipt in this
 * scope for explicit status checks. Aborting does not cancel host work.
 */
export function createManagerOperationPanels(mount, { operations, request, status, cancel, receiveArchive } = {}) {
  if (mount?.localName !== "div" || mount.hasChildNodes() || mounted.has(mount) ||
      [request, status].some(adapter => typeof adapter !== "function") ||
      (receiveArchive !== undefined && typeof receiveArchive !== "function") ||
      (cancel !== null && typeof cancel !== "function")) {
    throw new TypeError("Manager operations require their own empty mount and operation adapters.");
  }
  const grant = checkedGrant(operations);
  mounted.add(mount);
  const document = mount.ownerDocument;
  const adapters = { request, status, cancel };
  const usesArchiveReceiver = operation => receiveArchive !== undefined && archiveWriter(operation);
  let active = null;
  let pending = null;
  let latest = null;
  let fenced = false;
  let destroyed = false;
  let selectionRetired = false;

  function canRequest() {
    return pending === null && !fenced && !latest?.receipt;
  }

  function canCancel() {
    return cancel !== null && latest?.receipt != null && !usesArchiveReceiver(latest.operation) &&
      latest.notice === "" && pendingReview(latest.snapshot?.state);
  }

  function resultCopy() {
    if (!latest) return "No operation requested.";
    const prefix = `${labels.get(latest.operation)}: `;
    const parts = [];
    if (latest.notice) parts.push(latest.notice);
    if (!latest.notice || (latest.snapshot && (latest.archive || latest.archiveLost))) {
      const { state, stage } = latest.snapshot;
      parts.push((latest.cancelUnconfirmed ? "Cancellation was not confirmed. " : "") +
        (needsReceipt(state) ? "Last reported host status: " : "") +
        stateCopy[state] + (stage === null ? "" : ` Last reported host stage: ${stageCopy[stage]}.`));
    }
    if (latest.archive) parts.push("Waiting for the verified archive result.");
    if (latest.archiveLost) {
      parts.push("Archive result delivery was not confirmed. Check the original host terminal; do not retry from Studio.");
    }
    return prefix + parts.join(" ");
  }

  function sync() {
    if (active === null) return;
    for (const control of active.requests) control.disabled = !canRequest();
    active.refresh.hidden = !latest?.receipt;
    active.refresh.disabled = active.refresh.hidden || pending !== null;
    active.cancel.hidden = !canCancel();
    active.cancel.disabled = active.cancel.hidden || pending !== null;
    if (selectionRetired) active.toolbar.hidden = true;
    const reading = pending?.panel === active && !pending.controller.signal.aborted;
    const copy = reading ? `${labels.get(latest.operation)}: ${busyCopy[pending.kind]}` : resultCopy();
    if (active.notice.textContent !== copy) active.notice.textContent = copy;
    active.closing.hidden = pending === null || pending.panel === active;
  }

  function unverified(kind) {
    if (kind === "request") {
      fenced = true;
      latest.notice = "Request acknowledgement was not verified. Check on the host before requesting again.";
    } else if (kind === "cancel") {
      latest.notice = "Cancellation could not be verified. Check status or use the local host controls.";
    } else if (archiveWriter(latest.operation)) {
      latest.notice = "Host status could not be verified. A Studio disconnect is not a result; check the host terminal.";
    } else {
      latest.notice = "Host status could not be verified. Check status again or use the local host controls.";
    }
  }

  async function watchArchive(entry) {
    const receipt = entry.receipt;
    const controller = entry.archive = new AbortController();
    fenced = true;
    let state;
    try {
      state = await receiveArchive(entry.operation, receipt, controller.signal,
        () => { entry.archiveProofSent = true; });
    } catch { /* No result, resend or fallback. */ }
    if (destroyed || latest !== entry || controller.signal.aborted) return;
    entry.archive = null;
    if (state === "completed" || state === "refused" || state === "uncertain") {
      entry.receipt = null;
      entry.snapshot = { state, stage: null };
      entry.notice = "";
      if (pending?.kind === "status") pending.controller.abort();
    } else {
      // Socket loss does not tell us whether the local review admitted a handoff.
      entry.archiveLost = true;
    }
    sync();
  }

  async function send(panel, kind, operation) {
    if (selectionRetired || active !== panel || !mount.contains(panel.root) || pending !== null) return;
    if (kind === "request") {
      if (!canRequest() || !grant.has(operation)) return;
      latest = {
        operation, receipt: null, snapshot: null, notice: "", cancelUnconfirmed: false, archive: null, archiveLost: false,
        archiveProofSent: false,
      };
    } else if (!latest?.receipt || (kind === "cancel" && !canCancel())) {
      return;
    }
    const entry = latest;
    const withArchive = usesArchiveReceiver(entry.operation);
    const controller = new AbortController();
    const ticket = { panel, kind, controller };
    pending = ticket;
    sync();
    const current = () => pending === ticket && latest === entry && active === panel &&
      !controller.signal.aborted && mount.contains(panel.root);
    try {
      const raw = await adapters[kind](kind === "request" ? entry.operation : entry.receipt,
        { signal: controller.signal });
      if (!current()) return;
      if (kind === "request") {
        entry.receipt = raw === null ? null : checkedReceipt(raw);
        entry.notice = entry.receipt === null
          ? "Request was not accepted. No receipt was allocated."
          : "Request received. Check status for the host’s response.";
        if (entry.receipt !== null && withArchive) void watchArchive(entry);
      } else {
        const snapshot = checkedStatus(raw, kind, entry.snapshot?.state);
        if (snapshot.state === "host-handoff" && !(kind === "status" && archiveWriter(entry.operation))) {
          throw new TypeError();
        }
        // A writer's completion can only come through its verified result receiver.
        if (withArchive && snapshot.state === "completed") throw new TypeError();
        if (!current()) return;
        entry.snapshot = snapshot;
        entry.notice = "";
        entry.cancelUnconfirmed = kind === "cancel" && snapshot.state !== "cancelled";
        if (!needsReceipt(snapshot.state)) {
          entry.receipt = null;
          // Handoff closes the proposal lane; its independent result can still arrive.
          if (snapshot.state !== "host-handoff") {
            entry.archive?.abort();
            entry.archive = null;
            entry.archiveLost = false;
          }
        }
        if (snapshot.state === "uncertain" || snapshot.state === "host-handoff") fenced = true;
      }
    } catch {
      if (current()) unverified(kind);
    } finally {
      // If the caller removed the dedicated root without notifying us, do not
      // make a dropped acknowledgement look like a safe opportunity to retry.
      if (active === panel && !controller.signal.aborted && !mount.contains(panel.root)) unverified(kind);
      pending = null;
      sync();
    }
  }

  function build(kind) {
    const root = element(document, "section", "workspace-manager-card");
    const toolbar = element(document, "div", "workspace-manager-toolbar");
    const notice = element(document, "p");
    notice.setAttribute("role", "status");
    const closing = element(document, "p", "", "Waiting for the previous browser call to close.");
    const panel = { kind, root, toolbar, requests: [], notice, closing };
    for (const [operation, label] of panelActions[kind]) {
      if (!grant.has(operation)) continue;
      const action = button(document, `Request: ${label}`, () => void send(panel, "request", operation));
      panel.requests.push(action);
      toolbar.append(action);
    }
    panel.refresh = button(document, "Check status", () => void send(panel, "status"));
    panel.cancel = button(document, "Cancel before dispatch", () => void send(panel, "cancel"));
    toolbar.append(panel.refresh, panel.cancel);
    root.append(element(document, "h3", "", "Host-reviewed operations"));
    root.append(element(document, "p", "", panel.requests.length
      ? "Requests only ask for local host review. Choose targets and confirm on the host."
      : "This scope does not grant requests in this section."));
    root.append(toolbar, notice, closing, element(document, "p", "",
      "Leaving this view does not cancel local review or running work."));
    return panel;
  }

  function show(kind) {
    if (kind !== null && (typeof kind !== "string" || !Object.hasOwn(panelActions, kind))) {
      throw new TypeError("Unknown manager operation panel.");
    }
    if (destroyed || selectionRetired || (active?.kind ?? null) === kind) return;
    active = kind === null ? null : build(kind);
    if (active === null) mount.replaceChildren();
    else mount.replaceChildren(active.root);
    if (pending && !pending.controller.signal.aborted) {
      unverified(pending.kind);
      pending.controller.abort();
    }
    sync();
  }

  function retireSelection() {
    if (destroyed) return false;
    if (selectionRetired) return true;
    if (!latest) {
      destroy();
      return false;
    }
    selectionRetired = true;
    fenced = true;
    if (pending?.kind === "request" && !latest.receipt) unverified("request");
    pending?.controller.abort();
    latest.receipt = null;
    // Only the already-sent proof can survive the selected row. Its send
    // does not establish that the host received it or admitted a handoff.
    if (latest.archive && !latest.archiveProofSent) {
      latest.archive.abort();
      latest.archive = null;
      latest.archiveLost = true;
    }
    sync();
    return true;
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    active = null;
    latest?.archive?.abort();
    latest = null;
    mount.replaceChildren();
    pending?.controller.abort();
  }

  return Object.freeze({ show, destroy, retireSelection });
}

const workspaceOperations = Object.freeze({
  "workspace-backup": 98, "workspace-inspect": 105, "workspace-restore": 114,
});
const liveWorkspaceOperations = Object.freeze({
  ...workspaceOperations,
  "session-inspect": 110, "session-restore": 116, "workspace-purge": 112,
});
const workspaceResult = Object.freeze({
  p: "waiting-local-review", r: "reviewing", h: "reviewed-not-dispatched",
  a: "host-handoff", n: "refused", s: "completed", u: "uncertain",
});
const word32 = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/u;
const archiveProtocol = "oc-box.archive-result.v1";
const archiveResult = Object.freeze({ s: "completed", n: "refused", u: "uncertain" });

function receiveArchiveResult(window, origin, key, currentDocument, signal, mayProve, onProof, loopbackOffline = false) {
  const { subtle } = window.crypto;
  const encoder = new TextEncoder();
  const online = () => loopbackOffline || window.navigator?.onLine !== false;
  const input = (stage, ...parts) => new Uint8Array([
    ...encoder.encode(`oc-box/studio-manager/archive-receiver-${stage}/v1\0`), ...parts.flatMap(part => [...part]),
  ]);
  if (signal.aborted || !currentDocument() || !online()) return null;
  const socket = new window.WebSocket(`${origin}/oc-box/studio/archive-result`, archiveProtocol);
  socket.binaryType = "arraybuffer";
  return new Promise(resolve => {
    const now = window.performance.now();
    const deadline = now + 420_000, proofDeadline = now + 12_000;
    let phase = "challenge", challenge, done = false;
    const fail = () => finish(null);
    const lost = () => { if (phase !== "verifying") fail(); };
    const timer = window.setTimeout(fail, 420_000);
    const proofTimer = window.setTimeout(fail, 12_000);
    const live = () => !done && !signal.aborted && currentDocument() &&
      online() && window.performance.now() < deadline;
    function finish(state) {
      if (done) return;
      done = true;
      key = challenge = null;
      window.clearTimeout(timer);
      window.clearTimeout(proofTimer);
      signal.removeEventListener("abort", fail);
      window.removeEventListener("pagehide", fail);
      window.removeEventListener("offline", fail);
      socket.removeEventListener("message", message);
      socket.removeEventListener("close", lost);
      socket.removeEventListener("error", lost);
      try { socket.close(); } catch { /* Loss is not a result. */ }
      resolve(state);
    }
    async function message(event) {
      try {
        if (!live() || socket.protocol !== archiveProtocol || !(event.data instanceof ArrayBuffer)) return fail();
        const bytes = new Uint8Array(event.data);
        if (phase === "challenge" && bytes.length === 32) {
          if (mayProve && !mayProve()) return fail();
          phase = "signing";
          challenge = bytes;
          const proof = await subtle.sign("HMAC", key, input("prove", challenge));
          if (!live() || (mayProve && !mayProve()) || window.performance.now() >= proofDeadline ||
              socket.readyState !== window.WebSocket.OPEN) return fail();
          phase = "waiting";
          socket.send(proof); // The only application bytes sent on this connection.
          onProof();
          window.clearTimeout(proofTimer);
        } else if (phase === "waiting" && bytes.length === 33) {
          phase = "verifying";
          const code = String.fromCharCode(bytes[0]);
          if (!Object.hasOwn(archiveResult, code) || await subtle.verify("HMAC", key, bytes.subarray(1),
            input("result", challenge, bytes.subarray(0, 1))) !== true || !live()) return fail();
          finish(archiveResult[code]);
        } else fail();
      } catch { fail(); }
    }
    signal.addEventListener("abort", fail, { once: true });
    window.addEventListener("pagehide", fail, { once: true });
    window.addEventListener("offline", fail, { once: true });
    socket.addEventListener("message", message);
    socket.addEventListener("close", lost);
    socket.addEventListener("error", lost);
  });
}

/** Mount only when the original document has received host opt-in evidence.
 * The signer is private to the mount; the page sends only an opcode and nonces.
 */
export async function mountWorkspaceProposals(mount, window, readKey, currentDocument, originalDocument, session = null) {
  const { subtle } = window.crypto;
  const loopbackOffline = window.navigator?.onLine === false;
  const origin = window.location.origin;
  const archiveOrigin = session?.archiveOrigin ?? mount.dataset?.archiveResult;
  const sibling = /^(https?):\/\/manager\.([0-9a-f]{32})\.localhost:([1-9][0-9]{0,4})$/u.exec(origin);
  const receiver = /^(wss?):\/\/result\.([0-9a-f]{32})\.localhost:([1-9][0-9]{0,4})$/u.exec(archiveOrigin);
  const receive = sibling !== null && sibling[0] === origin && receiver !== null &&
    receiver[0] === archiveOrigin &&
    receiver[1] === (sibling[1] === "https" ? "wss" : "ws") &&
    receiver[2] === sibling[2] &&
    receiver[3] !== sibling[3] && Number(receiver[3]) <= 65535 &&
    typeof window.WebSocket === "function" && window.WebSocket.OPEN === 1 &&
    typeof originalDocument === "function";
  const encoder = new TextEncoder();
  const encode = bytes => window.btoa(String.fromCharCode(...bytes)).replaceAll("+", "-")
    .replaceAll("/", "_").replace(/=$/u, "");
  const decode = word => {
    if (word32.exec(word)?.[0] !== word) throw new TypeError();
    return Uint8Array.from(window.atob(word.replaceAll("-", "+").replaceAll("_", "/") + "="),
      byte => byte.charCodeAt(0));
  };
  const input = (stage, ...parts) => Uint8Array.from([
    ...encoder.encode(`oc-box/studio-manager/workspace-operation-${stage}/v1\0`),
    ...parts.flatMap(part => [...part]),
  ]);
  const liveOps = session === null
    ? mount?.dataset?.liveOperations === "true"
    : session.liveOperations === true;
  if (session !== null && ((!receive && !liveOps) || !Number.isInteger(session.index) || session.index < 0 || session.index >= 16)) {
    throw new TypeError();
  }
  const catalog = session === null ? null : decode(session.catalog);
  const opcodes = session !== null ? {"session-backup": 115} : liveOps ? liveWorkspaceOperations : workspaceOperations;
  const proposalWord = operation => {
    const word = new Uint8Array(32);
    word[0] = opcodes[operation];
    if (session !== null) word[1] = session.index;
    return word;
  };
  function receiptToken(receipt) {
    const token = new Uint8Array(32);
    token.set(checkedReceipt(receipt).match(/../gu).map(byte => Number.parseInt(byte, 16)));
    return token;
  }
  const derived = new Uint8Array(await subtle.sign("HMAC", readKey,
    input(session === null ? "key" : "session-backup-key")));
  let key;
  try {
    if (!currentDocument()) throw new TypeError();
    key = await subtle.importKey("raw", derived, {name: "HMAC", hash: "SHA-256"}, false, ["sign", "verify"]);
  } finally { derived.fill(0); }

  async function exchange(stage, token, word, signal) {
    const controller = new AbortController();
    const deadline = window.performance.now() + 5500;
    const abort = () => controller.abort();
    const timer = window.setTimeout(abort, 5500);
    signal.addEventListener("abort", abort, { once: true });
    const check = () => {
      if (key === null || !currentDocument() || signal.aborted || controller.signal.aborted ||
          window.performance.now() >= deadline) throw new TypeError();
    };
    try {
      check();
      const selected = stage === "propose" && catalog !== null ? [catalog] : [];
      const proof = new Uint8Array(await subtle.sign("HMAC", key, input(stage, token, ...selected, word)));
      check();
      const url = `${origin}/oc-box/studio/${session === null ? "workspace-operation" : "session-backup"}/${stage}`;
      const response = await window.fetch(url, {
        method: "POST", credentials: "omit", mode: "same-origin", redirect: "error", cache: "no-store",
        referrerPolicy: "origin", signal: controller.signal,
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: `ticket=${encode(token)}${selected.length ? `&catalog=${session.catalog}` : ""}&word=${encode(word)}&proof=${encode(proof)}`,
      });
      check();
      const headers = response.headers;
      if (response.type !== "basic" || response.url !== url || response.redirected ||
          headers.get("cache-control") !== "no-store" || headers.has("content-encoding")) throw new TypeError();
      if (stage === "propose") {
        if (response.status !== 204 || headers.has("content-length") || headers.has("content-type")) throw new TypeError();
        return;
      }
      if (response.status !== 200 || headers.get("content-type") !== "text/plain" ||
          headers.get("content-length") !== "44" || headers.get("x-content-type-options") !== "nosniff" ||
          !response.body) throw new TypeError();
      const bytes = new Uint8Array(44);
      const reader = response.body.getReader();
      let offset = 0, ended = false;
      try {
        for (;;) {
          const { value, done } = await reader.read();
          check();
          if (done) { ended = true; break; }
          if (!value.byteLength || value.byteLength > 44 - offset) throw new TypeError();
          bytes.set(value, offset);
          offset += value.byteLength;
        }
      } finally {
        if (!ended) void reader.cancel().catch(() => {});
        reader.releaseLock();
      }
      if (offset !== 44) throw new TypeError();
      const code = String.fromCharCode(bytes[0]);
      if (!Object.hasOwn(workspaceResult, code) || await subtle.verify("HMAC", key,
        decode(String.fromCharCode(...bytes.subarray(1))),
        input("result", bytes.subarray(0, 1), token, word)) !== true) throw new TypeError();
      check();
      return { state: workspaceResult[code], stage: null };
    } finally {
      window.clearTimeout(timer);
      signal.removeEventListener("abort", abort);
    }
  }

  if (!currentDocument()) throw new TypeError();
  const panels = createManagerOperationPanels(mount, {
    operations: Object.keys(opcodes).filter(operation => receive || liveOps || !archiveWriter(operation)),
    cancel: null,
    async request(operation, { signal }) {
      if (!Object.hasOwn(opcodes, operation)) throw new TypeError();
      const token = new Uint8Array(32);
      window.crypto.getRandomValues(token.subarray(0, 24));
      await exchange("propose", token, proposalWord(operation), signal);
      return Array.from(token.subarray(0, 24), byte => byte.toString(16).padStart(2, "0")).join("");
    },
    status(receipt, { signal }) {
      return exchange("status", receiptToken(receipt), window.crypto.getRandomValues(new Uint8Array(32)), signal);
    },
    receiveArchive: receive ? async (operation, receipt, signal, onProof) => {
      if (!archiveWriter(operation) || key === null || !currentDocument() || signal.aborted) return null;
      const secret = new Uint8Array(await subtle.sign("HMAC", key,
        input("archive-receiver-key", receiptToken(receipt), ...(catalog ? [catalog] : []), proposalWord(operation))));
      let resultKey;
      try {
        if (!currentDocument() || signal.aborted) return null;
        resultKey = await subtle.importKey("raw", secret, {name: "HMAC", hash: "SHA-256"}, false, ["sign", "verify"]);
      } finally { secret.fill(0); }
      if (!currentDocument() || signal.aborted) return null;
      return receiveArchiveResult(window, archiveOrigin, resultKey, originalDocument, signal,
        session === null ? null : currentDocument, onProof, loopbackOffline);
    } : undefined,
  });
  if (session === null) return panels;
  return Object.freeze({
    show: panels.show,
    retireSelection() {
      key = null;
      return panels.retireSelection();
    },
    destroy() {
      key = null;
      panels.destroy();
    },
  });
}

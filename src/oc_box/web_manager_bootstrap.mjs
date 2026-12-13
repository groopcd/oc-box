import { prepareManagerWorkspaceApproval, readManagerEnrollmentSlot } from "./web_manager_read_panels.mjs";

const launch = document.getElementById("studio-launch");
const status = document.getElementById("studio-status");
const frameHost = document.getElementById("studio-frame");
const approval = document.getElementById("studio-approval-check");
const tabs = document.getElementById("studio-approved-panels");
const settingsMount = document.getElementById("studio-settings");
const actionsMount = document.getElementById("studio-workspace-actions");
const terminalMount = document.getElementById("studio-terminal");
const chatChoice = document.getElementById("studio-chat-choice");
const captions = Object.freeze({
  status: "Status", sessions: "Sessions", logs: "Logs", storage: "Storage", backups: "Backup/Restore",
  terminals: "Terminals",
});
const manager = /^http:\/\/manager\.([0-9a-f]{32})\.localhost:[1-9][0-9]{0,4}$/u;
const native = /^http:\/\/native\.([0-9a-f]{32})\.localhost:[1-9][0-9]{0,4}$/u;
const word32 = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/u;
const encode = bytes => btoa(String.fromCharCode(...bytes)).replaceAll("+", "-")
  .replaceAll("/", "_").replace(/=$/u, "");
const decode = word => Uint8Array.from(atob(word.replaceAll("-", "+").replaceAll("_", "/") + "="),
  byte => byte.charCodeAt(0));
const hmac256 = { name: "HMAC", hash: "SHA-256" };
const sign = async (key, domain, ...parts) => new Uint8Array(await crypto.subtle.sign("HMAC", key,
  Uint8Array.from([...new TextEncoder().encode(domain), ...parts.flatMap(part => [...part])])));

function once(target, name, accept, signal) {
  return new Promise((resolve, reject) => {
    function clean() {
      target.removeEventListener(name, hear);
      signal.removeEventListener("abort", cancel);
    }
    function cancel() { clean(); reject(new TypeError()); }
    function hear(event) {
      if (event.isTrusted && accept(event)) {
        clean();
        resolve(event);
      }
    }
    if (signal.aborted) return cancel();
    target.addEventListener(name, hear);
    signal.addEventListener("abort", cancel, { once: true });
  });
}

function offerApprovedPanels(view, currentPage, settingsView, onApproved, autoActivate = false) {
  function retire() {
    onApproved = null;
    view.destroy();
    if (settingsView) {
      settingsView.destroy();
      settingsMount.hidden = true;
    }
    approval.hidden = tabs.hidden = status.hidden = true;
  }
  window.addEventListener("pagehide", retire, { once: true });
  async function discover() {
    if (approval.disabled || !currentPage()) return;
    approval.disabled = true;
    try {
      let panels = await view.checkApproval();
      if (autoActivate && !panels) {
        for (let attempt = 0; attempt < 30 && !panels && currentPage(); attempt += 1) {
          await new Promise(resolve => setTimeout(resolve, 100));
          if (!currentPage()) return;
          panels = await view.checkApproval();
        }
      }
      if (!currentPage()) return;
      if (!panels) {
        approval.hidden = false;
        launch.textContent = "No approved panels are available yet. Check the launcher terminal before trying again.";
        return;
      }
      const activate = onApproved;
      onApproved = null;
      activate?.();
      const selectTab = active => {
        for (const tab of tabs.querySelectorAll("button")) {
          tab.setAttribute("aria-selected", String(tab === active));
        }
      };
      const controls = panels.map(kind => {
        const button = document.createElement("button");
        button.type = "button";
        button.textContent = captions[kind];
        button.addEventListener("click", selected => {
          if (!selected.isTrusted || !currentPage()) return;
          selectTab(button);
          if (settingsView) {
            settingsView.hide();
            settingsMount.hidden = true;
          }
          status.hidden = kind === "terminals" || kind === "backups";
          view.show(kind);
        });
        return button;
      });
      view.show(panels[0]);
      tabs.replaceChildren(...controls);
      if (controls[0]) selectTab(controls[0]);
      tabs.hidden = status.hidden = false;
      approval.hidden = true;
      launch.textContent = "Approved workspace reads are available.";
      // This separate, signed check is attempted only from this gesture or auto-activation.
      // Failure cannot reveal Settings or disturb the approved read panels.
      if (settingsView && await settingsView.checkAvailability() && currentPage()) {
        const button = document.createElement("button");
        button.type = "button";
        button.textContent = "Settings";
        button.setAttribute("aria-selected", "false");
        button.addEventListener("click", selected => {
          if (!selected.isTrusted || !currentPage() || !settingsView.show()) return;
          selectTab(button);
          view.hide();
          status.hidden = true;
          settingsMount.hidden = false;
        });
        tabs.append(button);
      }
    } catch { retire(); }
    finally { approval.disabled = false; }
  }
  approval.addEventListener("click", event => {
    if (!event.isTrusted || approval.hidden || approval.disabled || !currentPage()) return;
    void discover();
  });
  if (autoActivate) {
    void discover();
  } else {
    approval.hidden = false;
  }
}

const turnNotices = Object.freeze({
  none: "",
  pending: "Native turn pending.",
  unconfirmed: "Native turn outcome unconfirmed.",
  verified: "Native turn verified.",
});

function offerChat(modules, key, sessionID, nativeOrigin, currentPage, readOnly = false, sendOnly = false) {
  const mount = document.getElementById("studio-chat");
  const refresh = document.getElementById("studio-refresh-chat");
  const notice = document.getElementById("studio-chat-status");
  const chat = document.getElementById("studio-open-chat");
  const stock = document.getElementById("studio-open-stock");
  const viewStatus = document.getElementById("studio-view-status");
  const checkTurn = sendOnly ? document.getElementById("studio-check-turn") : null;
  const turnStatus = sendOnly ? document.getElementById("studio-original-turn-status") : null;
  const transcriptMount = document.getElementById("workspace-studio-transcript");
  const draft = readOnly ? document.getElementById("studio-chat-draft") : null;
  if (readOnly && (draft?.localName !== "textarea" || !mount.contains(draft) || draft.closest("form"))) {
    throw new TypeError();
  }
  const controller = new AbortController();
  const alive = () => !controller.signal.aborted && currentPage() && mount.isConnected &&
    frameHost.isConnected && chatChoice.isConnected;
  const active = () => alive() && !mount.hidden;
  // Hiding the view is not loss of document/selection. The composer must not
  // discard its draft when the same exact root is shown again.
  let root = Object.freeze({ sessionID, generation: 0 });
  const selection = () => alive() ? root : null;
  const endpoint = `${location.origin}/oc-box/studio/chat`;
  const originalFrameURL = `${nativeOrigin}/oc-box/studio/original-frame`;
  const encoder = new TextEncoder();
  const checking = "Checking the original transcript once. Queueing does not confirm execution.";
  const manual = "Queueing does not confirm execution or a reply. Use Refresh transcript to check again.";
  let ordinal = 0, pending = null, opening = false, attempted = false;
  let stockFrame = null, stockMounted = false, stockWindow = null;
  let originalCheck = null;
  let follow = null, viewEpoch = {};

  const originalVisible = () => alive() && !document.hidden && !chatChoice.hidden &&
    document.getElementById("studio-frame") === frameHost &&
    document.getElementById("studio-chat-choice") === chatChoice &&
    document.getElementById("studio-chat") === mount && chatChoice.dataset.session === root.sessionID &&
    checkTurn?.parentNode === chatChoice && turnStatus?.parentNode === chatChoice &&
    mount.hidden && mount.inert && !frameHost.hidden && !frameHost.inert &&
    !opening && stockMounted && stockWindow !== null && frameHost.children.length === 1 &&
    stockFrame.parentNode === frameHost && stockFrame.contentWindow === stockWindow &&
    stockFrame.src === originalFrameURL && !stockFrame.hidden && !stockFrame.inert;
  const ownsOriginalCheck = check => originalCheck === check && originalVisible();
  const currentOriginalCheck = check => ownsOriginalCheck(check) &&
    !check.abort.signal.aborted && performance.now() < check.deadline;
  const checkingOriginal = () => originalCheck !== null && pending === originalCheck;

  const followVisible = () => active() && !document.hidden && !mount.inert &&
    document.getElementById("studio-chat") === mount &&
    document.getElementById("workspace-studio-transcript") === transcriptMount && mount.contains(transcriptMount);
  const ownsFollow = sample => follow === sample && viewEpoch === sample.epoch &&
    followVisible() && selection() === sample.root;
  const currentFollow = sample => ownsFollow(sample) && !sample.abort.signal.aborted &&
    performance.now() < sample.deadline;
  const followingRead = () => follow !== null && pending === follow;

  function stopFollow() {
    viewEpoch = {}; // Also disqualify an outstanding Send receipt from starting a read.
    if (follow === null) return;
    const sample = follow;
    follow = null;
    clearTimeout(sample.start);
    clearTimeout(sample.timeout);
    sample.abort.abort();
    if (notice.textContent === checking) notice.textContent = manual;
  }

  function stopOriginalCheck() {
    originalCheck?.abort.abort();
    originalCheck = null;
    if (turnStatus) turnStatus.textContent = "";
  }

  function stopObservations() {
    stopFollow();
    stopOriginalCheck();
  }

  function followOnce(epoch) {
    if (viewEpoch !== epoch || !followVisible()) return;
    // The queue receipt is independent of the read result. Take one ordinary
    // snapshot, then defer to Refresh.
    const lifetime = 6000;
    const sample = follow = { epoch, root, abort: new AbortController(), deadline: performance.now() + lifetime };
    notice.textContent = checking;
    sample.timeout = setTimeout(() => { if (follow === sample) stopFollow(); }, lifetime);
    sample.start = setTimeout(async () => {
      try {
        if (currentFollow(sample)) await load(false, sample);
      } catch {
        // The helper is an optional observation, never part of Send.
      } finally {
        if (follow === sample) stopFollow();
      }
    }, 750);
  }

  function controls() {
    chat.disabled = (pending !== null && !checkingOriginal()) || opening || !mount.hidden;
    stock.disabled = (pending !== null && !(stockMounted && followingRead())) ||
      opening || (!stockMounted && attempted) || !frameHost.hidden;
    refresh.disabled = pending !== null || opening;
    if (checkTurn && turnStatus) {
      checkTurn.hidden = turnStatus.hidden = !originalVisible();
      checkTurn.disabled = checkTurn.hidden || pending !== null;
    }
  }

  async function action(kind, text = "", sample = null) {
    const fromOriginal = sample !== null && sample === originalCheck;
    const current = () => sample === null ? active()
      : fromOriginal ? currentOriginalCheck(sample) : currentFollow(sample);
    if (!current() || pending || ordinal >= 0xffffffff ||
        (sample !== null && (kind !== 1 || text !== ""))) throw new TypeError();
    if (readOnly && ((kind !== 1 && kind !== 3) || text !== "")) throw new TypeError();
    pending = sample ?? {};
    controls();
    try {
      const value = encoder.encode(text);
      if (value.length > 4096) throw new TypeError();
      const prefix = new Uint8Array(5);
      new DataView(prefix.buffer).setUint32(0, ++ordinal);
      prefix[4] = kind;
      const tag = await sign(key, "oc-box/studio-manager/chat-action/v1\0", prefix, value);
      if (!current()) throw new TypeError();
      const body = Uint8Array.from([...prefix, ...tag, ...value]);
      const response = await fetch(endpoint, {
        method: "POST", credentials: "omit", mode: "same-origin", redirect: "error", cache: "no-store",
        headers: { "Content-Type": "application/octet-stream" }, signal: (sample?.abort ?? controller).signal, body,
      });
      if (!current() || response.type !== "basic" || response.status !== 200 || response.redirected ||
          response.url !== endpoint || response.headers.get("cache-control") !== "no-store" ||
          response.headers.get("content-type") !== "application/json" || response.headers.has("content-encoding") ||
          !response.body) throw new TypeError();
      const sizeText = response.headers.get("content-length");
      const size = Number(sizeText);
      if (String(size) !== sizeText || !Number.isSafeInteger(size) || size <= 0 ||
          size > ((kind === 1 || kind === 4) ? 512 * 1024 : 64)) throw new TypeError();
      const buffer = new Uint8Array(size);
      const reader = response.body.getReader();
      let n = 0, ended = false;
      try {
        for (;;) {
          const chunk = await reader.read();
          if (!current()) throw new TypeError();
          if (chunk.done) { ended = true; break; }
          if (!chunk.value.byteLength || chunk.value.byteLength > size - n) throw new TypeError();
          buffer.set(chunk.value, n);
          n += chunk.value.byteLength;
        }
      } finally {
        if (!ended) void reader.cancel().catch(() => {});
        reader.releaseLock();
      }
      if (n !== size || !current()) throw new TypeError();
      const raw = new TextDecoder("utf-8", { fatal: true, ignoreBOM: kind === 2 || sample !== null }).decode(buffer);
      const result = JSON.parse(raw);
      // Only accept the original route's compact receipt for starting a read.
      if ((kind === 2 || sample !== null) && JSON.stringify(result) !== raw) throw new TypeError();
      return result;
    } finally {
      pending = null;
      controls();
    }
  }

  const transcript = modules[0].createStudioTranscriptView(transcriptMount, selection);
  const composer = readOnly ? null : modules[1].createStudioComposerView(
    document.getElementById("workspace-studio-composer"), selection,
    async ({ sessionID, generation, text }) => {
      if (!active() || pending || opening || sessionID !== root.sessionID ||
          generation !== root.generation) return "refused";
      stopFollow();
      const epoch = viewEpoch;
      const result = await action(2, text);
      if (!result || Object.keys(result).length !== 1 ||
          !["queued", "refused", "unconfirmed"].includes(result.status)) throw new TypeError();
      if (result.status === "queued" && active()) {
        notice.textContent = manual;
        // A display-side failure cannot change the verified Send receipt.
        try { followOnce(epoch); } catch { stopFollow(); }
      }
      return result.status;
    }, { retainUncertainty: true });

  async function load(first, sample = null) {
    const current = () => sample === null ? active() : currentFollow(sample);
    if (!current() || pending || opening) return;
    const ticket = first ? transcript.begin() : transcript.beginRefresh() ?? transcript.begin();
    if (ticket === null) return;
    try {
      const value = await action(1, "", sample);
      if (!current()) return;
      if (sendOnly) {
        if (!value || !Object.hasOwn(value, "turnStatus")) throw new TypeError();
        const { turnStatus, ...snapshot } = value;
        if (typeof turnStatus !== "string" || !Object.hasOwn(turnNotices, turnStatus) ||
            !transcript.commit(ticket, snapshot)) throw new TypeError();
        notice.textContent = turnNotices[turnStatus];
      } else if (transcript.commit(ticket, value)) {
        notice.textContent = sample === null ? "" : manual;
      }
    } catch {
      if (current()) {
        transcript.commit(ticket, null);
        notice.textContent = sample === null ? "The original native transcript could not be verified." :
          "The automatic transcript check could not be verified. Use Refresh transcript.";
      }
    }
  }

  function show(original) {
    stopObservations();
    // Neither view is moved, reloaded, or given the other's draft.
    mount.hidden = mount.inert = original;
    frameHost.hidden = frameHost.inert = !original;
    chat.setAttribute("aria-pressed", String(!original));
    stock.setAttribute("aria-pressed", String(original));
    viewStatus.textContent = original
      ? "Original OpenCode is visible. Your Chat draft stays in Chat."
      : stockMounted
        ? "Chat is visible. The hidden Original OpenCode frame keeps its own draft."
        : "Chat is visible. Original OpenCode has not been opened.";
    controls();
    (original ? chat : stock).focus();
  }

  chat.addEventListener("click", event => {
    if (event.isTrusted && alive() && (!pending || checkingOriginal()) &&
        !opening && stockMounted && mount.hidden) show(false);
  });
  stock.addEventListener("click", async event => {
    if (!event.isTrusted || !active() || opening ||
        (pending && !(stockMounted && followingRead()))) return;
    if (stockMounted) {
      if (stockFrame.parentNode === frameHost && stockFrame.contentWindow) show(true);
      return;
    }
    if (attempted) return;
    stopFollow(); // Do not race an automatic read with the first stock mount.
    attempted = opening = true;
    controls();
    viewStatus.textContent = "Opening Original OpenCode for this same session…";
    const wait = new AbortController();
    const cancel = () => wait.abort();
    controller.signal.addEventListener("abort", cancel, { once: true });
    const timer = setTimeout(cancel, 60000);
    try {
      const frame = stockFrame = document.createElement("iframe");
      frame.title = "Original OpenCode";
      frame.width = "100%";
      frame.height = "460";
      const ready = once(window, "message", e =>
        e.origin === nativeOrigin && e.source === frame.contentWindow &&
        typeof e.data?.originalNonce === "string" && word32.exec(e.data.originalNonce)?.[0] === e.data.originalNonce,
        wait.signal);
      const loaded = once(frame, "load", () => true, wait.signal);
      frame.src = originalFrameURL;
      frameHost.append(frame);
      const [{ data: { originalNonce } }] = await Promise.all([ready, loaded]);
      const proof = encode(await sign(key, "oc-box/studio-manager/original-mount/v1\0", decode(originalNonce)));
      const owns = () => active() && !wait.signal.aborted && frame.parentNode === frameHost && frame.contentWindow;
      if (!owns()) throw new TypeError();
      const mounted = once(frame, "load", () => true, wait.signal);
      frame.contentWindow.postMessage({ originalNonce, originalProof: proof }, nativeOrigin);
      await mounted;
      if (sendOnly) {
        stockWindow = frame.contentWindow;
        // The WindowProxy can survive navigation. A later load permanently
        // retires Check turn for this mount without touching the stock frame.
        frame.addEventListener("load", event => {
          if (!event.isTrusted) return;
          stockWindow = null;
          stopOriginalCheck();
          controls();
        }, { signal: controller.signal });
      }
      // Load is just a scheduling hint, not proof the checked entry was sent.
      if (!owns() || (await action(3))?.mounted !== true || !owns()) throw new TypeError();
      stockMounted = true;
    } catch {
      if (alive()) viewStatus.textContent = "Original OpenCode could not be confirmed. Chat remains available.";
    } finally {
      cancel();
      clearTimeout(timer);
      controller.signal.removeEventListener("abort", cancel);
      opening = false;
      if (stockMounted) show(true);
      else controls();
    }
  });
  checkTurn?.addEventListener("click", async event => {
    if (event.isTrusted !== true || checkTurn.hidden || checkTurn.disabled || pending || !originalVisible()) return;
    const lifetime = 6000;
    const check = originalCheck = { abort: new AbortController(), deadline: performance.now() + lifetime };
    const timer = setTimeout(() => check.abort.abort(), lifetime);
    turnStatus.textContent = "Checking native turn…";
    try {
      const value = await action(1, "", check);
      if (!currentOriginalCheck(check) || value?.sessionID !== root.sessionID ||
          Object.keys(value).length !== 5 || typeof value.title !== "string" ||
          typeof value.hasEarlier !== "boolean" || !Array.isArray(value.messages) ||
          !Object.hasOwn(value, "turnStatus") || typeof value.turnStatus !== "string" ||
          !Object.hasOwn(turnNotices, value.turnStatus)) throw new TypeError();
      turnStatus.textContent = turnNotices[value.turnStatus] || "No reviewed native turn to check.";
    } catch {
      check.abort.abort();
      if (originalCheck === check) {
        turnStatus.textContent = originalVisible() ? "The native turn could not be checked." : "";
      }
    } finally {
      clearTimeout(timer);
      if (originalCheck === check) originalCheck = null;
    }
  }, { signal: controller.signal });
  const listenerOptions = { signal: controller.signal };
  window.addEventListener("popstate", stopObservations, listenerOptions);
  window.addEventListener("hashchange", stopObservations, listenerOptions);
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) stopFollow();
    if (sendOnly) {
      stopOriginalCheck();
      controls();
    }
  }, listenerOptions);
  window.addEventListener("pagehide", () => {
    stopObservations();
    controller.abort();
    key = null;
    transcript.clear();
    composer?.clear();
    if (draft) draft.value = "";
    mount.hidden = true;
  }, { once: true });
  refresh.addEventListener("click", event => {
    if (!event.isTrusted || !active() || pending || opening) return;
    stopFollow();
    void load(false);
  });
  chatChoice.hidden = false;
  mount.hidden = mount.inert = false;
  frameHost.hidden = frameHost.inert = true;
  viewStatus.textContent = "Chat is visible. Original OpenCode has not been opened.";
  controls();
  composer?.refresh();
  void load(true);
  return Object.freeze({
    async openSession(nextID) {
      if (!alive() || pending || opening || typeof nextID !== "string" ||
          /^ses[A-Za-z0-9_-]{1,125}$/u.exec(nextID)?.[0] !== nextID) return;
      stopObservations();
      if (mount.hidden) show(false);
      const prev = root;
      root = Object.freeze({ sessionID: nextID, generation: root.generation + 1 });
      chatChoice.dataset.session = nextID;
      composer?.refresh();
      const ticket = transcript.begin();
      if (ticket === null) return;
      try {
        const value = await action(4, nextID);
        if (!alive()) return;
        if (transcript.commit(ticket, value)) notice.textContent = "";
      } catch {
        if (alive()) {
          root = prev;
          chatChoice.dataset.session = prev.sessionID;
          transcript.commit(ticket, null);
          notice.textContent = "Could not load the selected session transcript.";
        }
      }
    },
  });
}

async function enroll() {
  const original = document;
  const origin = location.origin;
  const endpoint = `${origin}/studio`;
  const nativeOrigin = frameHost?.dataset.nativeOrigin;
  const left = manager.exec(origin), right = native.exec(nativeOrigin);
  if (!launch || !status?.hidden || !approval?.hidden || !tabs?.hidden ||
      (settingsMount && (!settingsMount.hidden || settingsMount.hasChildNodes())) ||
      (terminalMount && (!terminalMount.hidden || terminalMount.hasChildNodes())) ||
      !frameHost || frameHost.hasChildNodes() ||
      window !== window.top || !isSecureContext || !left || !right || right[0] !== nativeOrigin ||
      left[0] !== origin || left[1] !== right[1] || location.pathname !== "/studio" ||
      location.search || navigator.serviceWorker?.controller) throw new TypeError();
  let invitation = location.hash.slice(1);
  history.replaceState(null, "", endpoint);
  if (word32.exec(invitation)?.[0] !== invitation) {
    launch.textContent = "Open the complete one-use Studio link printed in the launcher terminal.";
    return;
  }
  const controller = new AbortController();
  const deadline = performance.now() + 25000;
  const abort = () => controller.abort();
  const timer = setTimeout(abort, 25000);
  window.addEventListener("pagehide", abort, { once: true });
  const currentPage = () => document === original && location.href === endpoint &&
    status.isConnected && approval.isConnected && tabs.isConnected &&
    !navigator.serviceWorker?.controller;
  const current = () => {
    if (controller.signal.aborted || performance.now() >= deadline ||
        !currentPage() || !status.hidden || !frameHost.isConnected) throw new TypeError();
  };
  const post = (url, body) => {
    current();
    return fetch(url, {
      method: "POST", credentials: "omit", mode: "same-origin", redirect: "error",
      cache: "no-store", referrerPolicy: "origin", signal: controller.signal,
      headers: { "Content-Type": "application/x-www-form-urlencoded" }, body,
    });
  };
  let view, settingsView, chatApi = null, proofSent = false;
  try {
    const chatMode = chatChoice !== null;
    const readOnly = chatChoice?.dataset.readOnly === "true";
    const sendOnly = chatChoice?.dataset.sendOnly === "true";
    const approvalRequired = readOnly || sendOnly;
    let chatModules, chatKey;
    const session = chatChoice?.dataset.session;
    if (chatChoice) {
      const chat = document.getElementById("studio-open-chat");
      const stock = document.getElementById("studio-open-stock");
      if (!chat || !stock || /^ses[A-Za-z0-9_-]{1,125}$/u.exec(session)?.[0] !== session) throw new TypeError();
      const modules = [import("./web_studio_transcript.mjs")];
      if (!readOnly) modules.push(import("./web_studio_composer.mjs"));
      chatModules = await Promise.all(modules);
      current();
    }
    // The Settings asset is never admitted after the invitation is spent.
    const settings = settingsMount ? await import("./web_manager_settings_panel.mjs") : null;
    if (settings) current();
    const autoPanels = approval.dataset.autoPanels === "true";
    const terminal = terminalMount ? await import("./web_manager_terminal_panel.mjs") : null;
    if (terminal) {
      current();
      if ((!sendOnly && !autoPanels) || readOnly || !settingsMount || !chatChoice) throw new TypeError();
    }
    const seed = crypto.getRandomValues(new Uint8Array(32));
    let key, body;
    try {
      key = await crypto.subtle.importKey("raw", seed, hmac256, false, ["sign"]);
      body = `invite=${invitation}&key=${encode(seed)}`;
      invitation = null;
    } finally { seed.fill(0); }
    const request = post(endpoint, body);
    body = null;
    const slot = await readManagerEnrollmentSlot(await request, endpoint, current);
    current();
    if (chatMode) {
      const chatSeed = await sign(key, "oc-box/studio-manager/chat-key/v1\0", decode(slot));
      try { chatKey = await crypto.subtle.importKey("raw", chatSeed, hmac256, false, ["sign"]); }
      finally { chatSeed.fill(0); }
      current();
    }
    view = await prepareManagerWorkspaceApproval(status, {
      enrollmentKey: key, slot, actionsMount,
      openSession: autoPanels ? id => { void chatApi?.openSession(id); } : null,
      terminalOptions: terminal ? {
        mount: terminalMount, session,
        attach: terminal.mountApprovedManagerTerminal,
        current: () => currentPage() && document.getElementById("studio-chat-choice") === chatChoice,
      } : null,
    });
    current();
    if (settings) {
      settingsView = await settings.prepareManagerSettingsProposal(settingsMount, { enrollmentKey: key, slot });
      current();
    }
    const frame = document.createElement("iframe");
    frame.title = "Original Studio workspace";
    frame.hidden = chatMode;
    const committed = once(window, "message", event =>
      event.origin === nativeOrigin && event.source === frame.contentWindow &&
      event.data?.slot === slot && typeof event.data?.commitment === "string" &&
      word32.exec(event.data.commitment)?.[0] === event.data.commitment, controller.signal);
    const loaded = once(frame, "load", () => true, controller.signal);
    frame.src = `${nativeOrigin}/oc-box/studio/frame`;
    frameHost.append(frame);
    const [{ data: { commitment } }] = await Promise.all([committed, loaded]);
    current();

    const slotBytes = decode(slot);
    const pin = encode(await sign(key, "studio-tab-fixture/v1/pin\0", slotBytes, decode(commitment)));
    const derived = await sign(key, "oc-box/studio-manager/document-key/v1\0", slotBytes);
    key = null;
    let documentKey;
    try { documentKey = await crypto.subtle.importKey("raw", derived, hmac256, false, ["sign"]); }
    finally { derived.fill(0); }
    const binding = await readManagerEnrollmentSlot(
      await post(endpoint, `slot=${slot}&commitment=${commitment}&proof=${pin}`), endpoint, current);
    current();
    if (frame.parentNode !== frameHost || !frame.contentWindow) throw new TypeError();
    const nextLoad = chatMode ? once(window, "message", event =>
      event.origin === nativeOrigin && event.source === frame.contentWindow &&
      event.data?.slot === slot && event.data?.chatReady === true, controller.signal)
      : once(frame, "load", () => true, controller.signal);
    frame.contentWindow.postMessage({ slot, binding, view: chatMode ? "chat" : "stock" }, nativeOrigin);
    await nextLoad;
    current();
    if (frame.parentNode !== frameHost) throw new TypeError();
    // Load only schedules the attempt. The host checks its original launch
    // records before issuing the challenge, not the iframe or its URL here.
    const documentPath = `${origin}/oc-box/studio/document`;
    const challenge = await readManagerEnrollmentSlot(
      await post(documentPath, `slot=${slot}`), documentPath, current);
    const proof = encode(await sign(documentKey, "oc-box/studio-manager/document-proof/v1\0", decode(challenge)));
    documentKey = null;
    const reply = await post(documentPath, `challenge=${challenge}&proof=${proof}`);
    current();
    // The fixed 204 has no HTTP body. Chromium may still expose a stream
    // object for it, so do not equate that object's identity with framing.
    if (reply.status !== 204 || reply.type !== "basic" || reply.redirected || reply.url !== documentPath ||
        reply.headers.get("cache-control") !== "no-store" || reply.headers.has("content-length") ||
        reply.headers.has("content-type") || reply.headers.has("content-encoding")) throw new TypeError();
    proofSent = true;
    if (chatMode) {
      frame.remove();
      if (!approvalRequired) chatApi = offerChat(chatModules, chatKey, session, nativeOrigin, currentPage);
    }
    const mainEl = document.querySelector("main");
    if (mainEl && typeof PointerEvent === "function") {
      let dragging = false;
      const inGutter = x => {
        if (window.innerWidth < 1120) return false;
        const left = document.getElementById("studio-chat-choice")?.getBoundingClientRect();
        const right = tabs.getBoundingClientRect();
        return left && right.width > 0 && x >= left.right - 4 && x <= right.left + 4;
      };
      mainEl.addEventListener("pointermove", ev => {
        if (dragging) {
          const r = mainEl.getBoundingClientRect();
          const pct = Math.min(72, Math.max(28, ((ev.clientX - r.left) / r.width) * 100));
          mainEl.style.setProperty("--studio-left", `${pct.toFixed(1)}%`);
        } else {
          mainEl.style.cursor = inGutter(ev.clientX) ? "col-resize" : "";
        }
      });
      mainEl.addEventListener("pointerdown", ev => {
        if (!ev.isTrusted || ev.button !== 0 || !inGutter(ev.clientX)) return;
        dragging = true;
        mainEl.setPointerCapture?.(ev.pointerId);
        ev.preventDefault();
      });
      mainEl.addEventListener("pointerup", () => { dragging = false; mainEl.style.cursor = ""; });
      mainEl.addEventListener("dblclick", ev => {
        if (ev.isTrusted && inGutter(ev.clientX)) mainEl.style.removeProperty("--studio-left");
      });
    }
    launch.textContent = autoPanels
      ? "Studio workspace verified. Loading panels…"
      : "Manager document verified. Type APPROVE in the launcher terminal, then select Show approved panels here.";
    offerApprovedPanels(view, currentPage, settingsView, approvalRequired
      ? () => { chatApi = offerChat(chatModules, chatKey, session, nativeOrigin, currentPage, readOnly, sendOnly); }
      : null, autoPanels);
  } finally {
    if (!proofSent) {
      view?.destroy();
      settingsView?.destroy();
    }
    abort();
    clearTimeout(timer);
    window.removeEventListener("pagehide", abort);
  }
}

void enroll().catch(() => {
  if (launch?.isConnected) {
    launch.textContent = "The Studio launch could not be verified. Check the launcher terminal before opening another link.";
  }
});

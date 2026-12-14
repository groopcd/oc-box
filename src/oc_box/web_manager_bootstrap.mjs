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
const manager = /^(https?):\/\/manager\.([0-9a-f]{32})\.localhost:[1-9][0-9]{0,4}$/u;
const native = /^(https?):\/\/native\.([0-9a-f]{32})\.localhost:[1-9][0-9]{0,4}$/u;
const word32 = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/u;
const encode = bytes => btoa(String.fromCharCode(...bytes)).replaceAll("+", "-")
  .replaceAll("/", "_").replace(/=$/u, "");
const decode = word => Uint8Array.from(atob(word.replaceAll("-", "+").replaceAll("_", "/") + "="),
  byte => byte.charCodeAt(0));
const hmac256 = { name: "HMAC", hash: "SHA-256" };
function concatBytes(...parts) {
  let total = 0;
  for (const part of parts) total += part.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}
const sign = async (key, domain, ...parts) => new Uint8Array(await crypto.subtle.sign("HMAC", key,
  concatBytes(new TextEncoder().encode(domain), ...parts)));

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

const layoutNotes = Object.freeze({
  studio: ["Studio.", "Sessions, chat and workspace context. Drag the dividers, or focus one and use the arrow keys."],
  focus: ["Chat focus.", "Full-width conversation without the workspace inspector."],
  manager: ["Workspace manager.", "Full-width Status, Sessions, Logs, Storage, Backup/Restore, Terminals, and Settings."],
});

function offerApprovedPanels(view, currentPage, settingsView, onApproved, autoActivate = false, onPanelsReady = null, onPanelChange = null) {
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
      const navActions = [];
      const controls = panels.map(kind => {
        const button = document.createElement("button");
        button.type = "button";
        button.textContent = captions[kind];
        const activatePanel = () => {
          if (!currentPage()) return;
          selectTab(button);
          if (settingsView) {
            settingsView.hide();
            settingsMount.hidden = true;
          }
          const handled = onPanelChange?.(kind) === true;
          if (handled) {
            view.hide();
            status.hidden = true;
          } else {
            status.hidden = kind === "terminals" || kind === "backups";
            view.show(kind);
          }
        };
        button.addEventListener("click", selected => {
          if (!selected.isTrusted) return;
          activatePanel();
        });
        navActions.push({ label: captions[kind], button, activate: activatePanel });
        return button;
      });
      if (onPanelChange?.(panels[0]) === true) {
        status.hidden = true;
      } else {
        view.show(panels[0]);
        status.hidden = false;
      }
      tabs.replaceChildren(...controls);
      if (controls[0]) selectTab(controls[0]);
      tabs.hidden = false;
      approval.hidden = true;
      launch.textContent = "Approved workspace reads are available.";
      // This separate, signed check is attempted only from this gesture or auto-activation.
      // Failure cannot reveal Settings or disturb the approved read panels.
      if (settingsView && await settingsView.checkAvailability() && currentPage()) {
        const button = document.createElement("button");
        button.type = "button";
        button.textContent = "Settings";
        button.setAttribute("aria-selected", "false");
        const activateSettings = () => {
          if (!currentPage()) return;
          selectTab(button);
          view.hide();
          status.hidden = true;
          if (onPanelChange?.("settings") === true) {
            settingsView.hide();
            settingsMount.hidden = true;
          } else if (settingsView.show()) {
            settingsMount.hidden = false;
          }
        };
        button.addEventListener("click", selected => {
          if (!selected.isTrusted) return;
          activateSettings();
        });
        navActions.push({ label: "Settings", button, activate: activateSettings });
        tabs.append(button);
      }
      onPanelsReady?.(navActions);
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

function offerChat(modules, key, sessionID, nativeOrigin, currentPage, readOnly = false, sendOnly = false, liveRail = false, livePanelsMod = null) {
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
  const manual = liveRail
    ? "Message queued; transcript updates automatically."
    : "Queueing does not confirm execution or a reply. Use Refresh transcript to check again.";
  let ordinal = 0, pending = null, opening = false, attempted = false;
  let prioritySend = false;
  let pendingWaiters = [];
  let lastTranscriptKey = "";
  let chatActive = false;
  let chatPollTimer = null;

  function waitForIdle(timeoutMs = 10000) {
    if (!pending) return Promise.resolve();
    return new Promise(resolve => {
      const done = () => {
        clearTimeout(t);
        pendingWaiters = pendingWaiters.filter(fn => fn !== done);
        resolve();
      };
      const t = setTimeout(done, timeoutMs);
      pendingWaiters.push(done);
    });
  }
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

  async function action(kind, text = "", sample = null, onProgress = null) {
    const fromOriginal = sample !== null && sample === originalCheck;
    const current = () => sample === null ? (kind >= 5 ? alive() : active())
      : fromOriginal ? currentOriginalCheck(sample) : currentFollow(sample);
    if (!current() || pending || ordinal >= 0xffffffff ||
        (sample !== null && (kind !== 1 || text !== ""))) throw new TypeError();
    if (readOnly && ((kind !== 1 && kind !== 3) || text !== "")) throw new TypeError();
    pending = sample ?? {};
    controls();
    try {
      const value = encoder.encode(text);
      if (value.length > (kind === 11 ? 36 * 1024 * 1024 : 4096)) throw new TypeError();
      const prefix = new Uint8Array(5);
      new DataView(prefix.buffer).setUint32(0, ++ordinal);
      prefix[4] = kind;
      const tag = await sign(key, "oc-box/studio-manager/chat-action/v1\0", prefix, value);
      if (!current()) throw new TypeError();
      const body = concatBytes(prefix, tag, value);
      let buffer;
      if (kind === 11 && onProgress && livePanelsMod?.postBinaryWithProgress) {
        buffer = await livePanelsMod.postBinaryWithProgress(
          endpoint, body, (sample?.abort ?? controller).signal, onProgress, 512 * 1024,
        );
        if (!current()) throw new TypeError();
      } else {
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
            size > ((kind === 1 || kind >= 4) ? 512 * 1024 : 64)) throw new TypeError();
        buffer = new Uint8Array(size);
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
      }
      const raw = new TextDecoder("utf-8", { fatal: true, ignoreBOM: kind === 2 || sample !== null }).decode(buffer);
      const result = JSON.parse(raw);
      // Only accept the original route's compact receipt for starting a read.
      if ((kind === 2 || sample !== null) && JSON.stringify(result) !== raw) throw new TypeError();
      return result;
    } finally {
      pending = null;
      controls();
      if (pendingWaiters.length) {
        const waiters = pendingWaiters;
        pendingWaiters = [];
        for (const wake of waiters) wake();
      }
    }
  }

  const transcript = (liveRail && livePanelsMod?.createLiveTranscriptView)
    ? livePanelsMod.createLiveTranscriptView(transcriptMount, selection)
    : modules[0].createStudioTranscriptView(transcriptMount, selection);
  const composerMount = document.getElementById("workspace-studio-composer");
  const composerSend = async ({ sessionID, generation, text, files = [], onProgress = null }) => {
    if (liveRail) prioritySend = true;
    try {
      if (liveRail) {
        const deadline = performance.now() + 10000;
        while (pending && active() && !opening && performance.now() < deadline) {
          await waitForIdle(Math.max(50, deadline - performance.now()));
        }
      }
      if (!active() || pending || opening || sessionID !== root.sessionID ||
          generation !== root.generation) return "refused";
      stopFollow();
      const epoch = viewEpoch;
      const result = (liveRail && Array.isArray(files) && files.length > 0)
        ? await action(11, JSON.stringify({ text, files }), null, onProgress)
        : await action(2, text);
      const code = result?.status;
      if (!result || typeof code !== "string" || !["queued", "refused", "unconfirmed"].includes(code)) {
        throw new TypeError();
      }
      if (!liveRail && Object.keys(result).length !== 1) throw new TypeError();
      if (code === "queued" && active()) {
        notice.textContent = manual;
        if (liveRail) {
          chatActive = true;
          transcript.setActivity?.({
            running: true, phase: "thinking", label: "Queued · waiting for OpenCode…", tools: [], jobs: 0,
          });
          scheduleChatPoll(500);
        } else {
          // A display-side failure cannot change the verified Send receipt.
          try { followOnce(epoch); } catch { stopFollow(); }
        }
      }
      return liveRail ? result : code;
    } finally {
      if (liveRail) prioritySend = false;
    }
  };
  const composer = readOnly ? null
    : (liveRail && livePanelsMod?.createLiveComposerView)
      ? livePanelsMod.createLiveComposerView(composerMount, selection, composerSend)
      : modules[1].createStudioComposerView(composerMount, selection, composerSend, { retainUncertainty: true });

  function transcriptKey(sid, value) {
    if (!value || typeof value !== "object") return sid + "\0";
    const { activity: _ignore, ...rest } = value;
    return sid + "\0" + JSON.stringify(rest);
  }

  function syncActivity(value) {
    const act = value?.activity ?? null;
    chatActive = Boolean(act?.running || (act?.jobs > 0));
    transcript.setActivity?.(act);
  }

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
        lastTranscriptKey = transcriptKey(root.sessionID, value);
        syncActivity(value);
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

  function stopChatPoll() {
    if (chatPollTimer !== null) {
      clearTimeout(chatPollTimer);
      chatPollTimer = null;
    }
  }

  async function pollLiveTranscript() {
    if (!liveRail || prioritySend || !active() || document.hidden || mount.inert || pending || opening) return;
    if (document.querySelector("main")?.dataset?.layout === "manager") return;
    const sid = root.sessionID;
    try {
      const value = await action(1);
      if (!active() || root.sessionID !== sid) return;
      syncActivity(value);
      const nextKey = transcriptKey(sid, value);
      if (nextKey === lastTranscriptKey) return;
      const stick = (transcriptMount.scrollHeight - transcriptMount.scrollTop - transcriptMount.clientHeight) < 90;
      const prevTop = transcriptMount.scrollTop;
      const ticket = transcript.beginRefresh() ?? transcript.begin();
      if (ticket !== null && transcript.commit(ticket, value)) {
        lastTranscriptKey = nextKey;
        notice.textContent = "";
        transcriptMount.scrollTop = stick ? transcriptMount.scrollHeight : prevTop;
        if (refreshSidebar) void refreshSidebar();
      }
    } catch { /* silent retry on next poll tick */ }
  }

  function scheduleChatPoll(delayMs = null) {
    stopChatPoll();
    if (!liveRail || !alive() || document.hidden) return;
    const wait = delayMs ?? (chatActive ? 1000 : 2500);
    chatPollTimer = setTimeout(async () => {
      chatPollTimer = null;
      await pollLiveTranscript();
      if (liveRail && alive() && !document.hidden) scheduleChatPoll();
    }, wait);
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
    if (document.hidden) {
      stopFollow();
      stopChatPoll();
    } else if (liveRail && alive()) {
      scheduleChatPoll(350);
    }
    if (sendOnly) {
      stopOriginalCheck();
      controls();
    }
  }, listenerOptions);
  window.addEventListener("pagehide", () => {
    stopObservations();
    stopChatPoll();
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
  let syncRailActive = () => {};
  let refreshRail = null;
  let refreshSidebar = null;
  let syncRailManagerNav = () => {};
  let handleLivePanel = null;

  async function runLive(kind, text = "", { wait = false } = {}) {
    if (!alive() || prioritySend) return null;
    if (wait) {
      for (let i = 0; i < 50 && (pending || opening) && alive() && !prioritySend; i += 1) {
        await new Promise(r => setTimeout(r, 60));
      }
    }
    if (!alive() || prioritySend || pending || opening) return null;
    return action(kind, text);
  }

  async function switchSession(nextID, nextTitle = "") {
    if (!alive() || pending || opening || typeof nextID !== "string" ||
        /^ses[A-Za-z0-9_-]{1,125}$/u.exec(nextID)?.[0] !== nextID) return;
    stopObservations();
    if (mount.hidden) show(false);
    const prev = root;
    root = Object.freeze({ sessionID: nextID, generation: root.generation + 1 });
    chatChoice.dataset.session = nextID;
    syncRailActive(nextID, nextTitle);
    composer?.refresh();
    const ticket = transcript.begin();
    if (ticket === null) return;
    try {
      const value = await action(4, nextID);
      if (!alive()) return;
      if (transcript.commit(ticket, value)) {
        lastTranscriptKey = transcriptKey(nextID, value);
        syncActivity(value);
        notice.textContent = "";
      }
      if (refreshSidebar) void refreshSidebar();
      if (liveRail) scheduleChatPoll();
    } catch {
      if (alive()) {
        root = prev;
        chatChoice.dataset.session = prev.sessionID;
        syncRailActive(prev.sessionID, "");
        transcript.commit(ticket, null);
        notice.textContent = "Could not load the selected session transcript.";
      }
    }
  }

  if (liveRail) {
    const mainEl = document.querySelector("main");
    if (mainEl) {
      const svgNS = "http://www.w3.org/2000/svg";
      const icon = pathD => {
        const svg = document.createElementNS(svgNS, "svg");
        svg.setAttribute("class", "studio-icon");
        svg.setAttribute("viewBox", "0 0 24 24");
        svg.setAttribute("aria-hidden", "true");
        const p = document.createElementNS(svgNS, "path");
        p.setAttribute("d", pathD);
        svg.append(p);
        return svg;
      };
      mainEl.dataset.studioRail = "true";
      mainEl.dataset.layout = "studio";

      // 1. Top Masthead matching the Studio README / original design
      const masthead = document.createElement("header");
      masthead.id = "studio-masthead";
      const brand = document.createElement("div");
      brand.className = "studio-brand";
      brand.append(icon("m12 2 9 5v10l-9 5-9-5V7zM3 7l9 5 9-5m-9 5v10m-4.5-17.5 9 5"),
        document.createTextNode("oc-box"));
      const project = document.createElement("div");
      project.className = "studio-project";
      const projEyebrow = document.createElement("span");
      projEyebrow.className = "studio-eyebrow";
      projEyebrow.textContent = "Workspace";
      const projName = document.createElement("bdi");
      projName.id = "studio-workspace-name";
      projName.textContent = "Private workspace";
      project.append(projEyebrow, projName);
      const guestTag = document.createElement("span");
      guestTag.className = "studio-guest-pill";
      guestTag.append(icon("M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8Zm-8 9v-2a5 5 0 0 1 5-5h6a5 5 0 0 1 5 5v2"),
        document.createTextNode("Live Studio"));
      const topEnd = document.createElement("div");
      topEnd.className = "studio-top-end";
      const privPill = document.createElement("span");
      privPill.className = "studio-tag";
      const dot = document.createElement("span");
      dot.className = "studio-dot";
      dot.setAttribute("aria-hidden", "true");
      privPill.append(dot, document.createTextNode("Private workspace"));
      topEnd.append(privPill);
      masthead.append(brand, project, guestTag, topEnd);

      // 2. Layout / status bar (A Studio | B Dashboard | C Chat focus | Workspace manager)
      const reviewBar = document.createElement("div");
      reviewBar.id = "studio-review-bar";
      const layoutNote = document.createElement("p");
      layoutNote.className = "studio-layout-note";
      const layoutStrong = document.createElement("strong");
      const layoutDesc = document.createElement("span");
      layoutNote.append(layoutStrong, document.createTextNode(" "), layoutDesc);
      const layoutPicker = document.createElement("nav");
      layoutPicker.className = "studio-layout-picker";
      layoutPicker.setAttribute("aria-label", "Workspace layout");
      const layoutButtons = new Map();

      let sessionSidebarApi = null;
      function applyLayout(mode, rightPane = null) {
        const next = Object.hasOwn(layoutNotes, mode) ? mode : "studio";
        const pane = rightPane ?? (next === "focus" ? "none" : "inspector");
        mainEl.dataset.layout = next;
        mainEl.dataset.rightPane = pane;
        mainEl.dataset.inspectorHidden = pane === "none" ? "true" : "false";
        if (next !== "manager") mainEl.dataset.railHidden = "false";
        const [lead, detail] = layoutNotes[next];
        layoutStrong.textContent = lead;
        layoutDesc.textContent = detail;
        for (const [k, btn] of layoutButtons) btn.setAttribute("aria-pressed", String(k === next));
        toggleInspector.setAttribute("aria-pressed", String(pane === "inspector"));
        toggleSidebar.setAttribute("aria-pressed", String(pane === "sidebar"));
        toggleRail.setAttribute("aria-pressed", String(mainEl.dataset.railHidden !== "true"));
        rail.hidden = mainEl.dataset.railHidden === "true" || next === "manager";
        sessionSidebarApi?.setDock(pane === "sidebar" ? "right" : "rail", mainEl, () => applyLayout("focus", "none"));
      }

      for (const [key, badge, label] of [
        ["studio", "", "Studio"],
        ["focus", "", "Chat focus"],
        ["manager", "", "Workspace manager"],
      ]) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.dataset.layoutOption = key;
        if (key === "manager") {
          btn.append(icon("M3 4h18v16H3zm7 0v16m0-10h11"), document.createTextNode(" " + label));
        } else {
          btn.textContent = label;
        }
        btn.addEventListener("click", ev => { if (ev.isTrusted) applyLayout(key); });
        layoutButtons.set(key, btn);
        layoutPicker.append(btn);
      }
      reviewBar.append(layoutNote, layoutPicker);

      // 3. Left Sessions / Open TUI Tabs rail + Workspace Manager nav
      const rail = document.createElement("aside");
      rail.id = "studio-sessions-rail";
      rail.setAttribute("aria-label", "Workspace sessions");
      const railHead = document.createElement("div");
      railHead.className = "studio-rail-head";
      const railHeading = document.createElement("h2");
      railHeading.textContent = "Sessions";
      const railLive = document.createElement("span");
      railLive.className = "studio-sidebar-state is-running";
      railLive.textContent = "● Live";
      railHead.append(railHeading, railLive);

      const search = document.createElement("input");
      search.type = "search";
      search.id = "studio-rail-search";
      search.placeholder = "Search sessions";
      search.setAttribute("aria-label", "Search sessions");
      search.autocomplete = "off";

      const tabBar = document.createElement("div");
      tabBar.className = "studio-rail-tabs";
      tabBar.setAttribute("role", "tablist");
      const tabDefs = [
        ["all", "All"],
        ["tabs", "TUI tabs"],
        ["archived", "Archived"],
      ];
      const tabButtons = new Map();
      let railSource = "all";
      let railData = { tuiTabs: [], history: [], archived: [], tuiStatus: "missing", workspace: "" };

      const list = document.createElement("div");
      list.className = "studio-rail-list";
      if (livePanelsMod?.makeSkeleton) list.append(livePanelsMod.makeSkeleton(document, 5, "rail"));

      const footer = document.createElement("p");
      footer.className = "studio-rail-footer";
      footer.setAttribute("role", "status");
      footer.textContent = "Loading sessions…";

      // 4. Visible keyboard + mouse draggable dividers
      const makeDivider = (id, label, kind) => {
        const div = document.createElement("div");
        div.id = id;
        div.className = "studio-divider";
        div.setAttribute("role", "separator");
        div.setAttribute("aria-orientation", "vertical");
        div.setAttribute("aria-label", label);
        div.title = "Drag or focus and use Left/Right arrows; double-click or Enter to reset";
        div.tabIndex = 0;
        div.addEventListener("pointerdown", ev => {
          if (!ev.isTrusted || ev.button !== 0) return;
          ev.preventDefault();
          ev.stopPropagation();
          const win = document.defaultView;
          const onMove = me => {
            if (!(me.buttons & 1)) { stopDrag(); return; }
            const r = mainEl.getBoundingClientRect();
            if (kind === "rail") {
              const px = Math.min(440, Math.max(180, me.clientX - r.left - 16));
              mainEl.style.setProperty("--studio-rail", `${Math.round(px)}px`);
            } else {
              const pct = Math.min(68, Math.max(22, ((r.right - me.clientX) / r.width) * 100));
              mainEl.style.setProperty("--studio-right", `${pct.toFixed(1)}%`);
              for (const el of document.querySelectorAll(
                "#studio-terminal > .workspace-manager-card, #studio-terminal .workspace-manager-terminal-dock, #studio-terminal details"
              )) {
                if (el.style.width) el.style.width = "";
              }
            }
          };
          const stopDrag = () => {
            win?.removeEventListener("pointermove", onMove);
            win?.removeEventListener("pointerup", stopDrag);
            win?.removeEventListener("pointercancel", stopDrag);
            win?.removeEventListener("blur", stopDrag);
          };
          win?.addEventListener("pointermove", onMove);
          win?.addEventListener("pointerup", stopDrag);
          win?.addEventListener("pointercancel", stopDrag);
          win?.addEventListener("blur", stopDrag);
        });
        div.addEventListener("dblclick", ev => {
          if (!ev.isTrusted) return;
          mainEl.style.removeProperty(kind === "rail" ? "--studio-rail" : "--studio-right");
        });
        div.addEventListener("keydown", ev => {
          if (!ev.isTrusted) return;
          if (ev.key === "Enter") {
            mainEl.style.removeProperty(kind === "rail" ? "--studio-rail" : "--studio-right");
            return;
          }
          if (ev.key !== "ArrowLeft" && ev.key !== "ArrowRight") return;
          ev.preventDefault();
          const dir = ev.key === "ArrowRight" ? 1 : -1;
          if (kind === "rail") {
            const cur = parseFloat(getComputedStyle(mainEl).getPropertyValue("--studio-rail")) || 260;
            mainEl.style.setProperty("--studio-rail", `${Math.min(440, Math.max(180, Math.round(cur + dir * 20)))}px`);
          } else {
            const cur = parseFloat(getComputedStyle(mainEl).getPropertyValue("--studio-right")) || 38;
            mainEl.style.setProperty("--studio-right", `${Math.min(68, Math.max(22, cur - dir * 2)).toFixed(1)}%`);
          }
        });
        return div;
      };
      const leftDivider = makeDivider("studio-divider-left", "Resize sessions pane", "rail");
      const rightDivider = makeDivider("studio-divider-right", "Resize workspace inspector", "right");

      // 5. Right Workspace Inspector header
      const inspectorHead = document.createElement("header");
      inspectorHead.id = "studio-inspector-head";
      const inspLeft = document.createElement("div");
      const inspEyebrow = document.createElement("p");
      inspEyebrow.className = "studio-eyebrow";
      inspEyebrow.textContent = "Workspace inspector";
      const inspTitle = document.createElement("h2");
      inspTitle.id = "studio-inspector-title";
      inspTitle.textContent = "Status";
      inspLeft.append(inspEyebrow, inspTitle);
      const inspClose = document.createElement("button");
      inspClose.type = "button";
      inspClose.id = "studio-inspector-close";
      inspClose.setAttribute("aria-label", "Close inspector");
      inspClose.textContent = "×";
      inspClose.addEventListener("click", ev => { if (ev.isTrusted) applyLayout("focus"); });
      inspectorHead.append(inspLeft, inspClose);

      // Active conversation title inside chatChoice header
      const convTitle = document.createElement("span");
      convTitle.id = "studio-conversation-title";
      convTitle.setAttribute("dir", "auto");
      convTitle.textContent = "";

      function makeRailRow(item, subtitle) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "studio-rail-item";
        btn.dataset.sessionId = item.id;
        btn.title = item.id;
        btn.setAttribute("aria-current", String(item.id === root.sessionID));
        const titleSpan = document.createElement("span");
        titleSpan.className = "studio-rail-title";
        titleSpan.setAttribute("dir", "auto");
        titleSpan.textContent = item.title;
        const meta = document.createElement("small");
        meta.textContent = subtitle;
        btn.append(titleSpan, meta);
        btn.addEventListener("click", ev => {
          if (!ev.isTrusted || !alive()) return;
          if (item.archived) {
            footer.textContent = "Archived session — unarchive in the Sessions tab to resume chat.";
            return;
          }
          if (mainEl.dataset.layout === "manager") applyLayout("studio");
          void switchSession(item.id, item.title);
        });
        return btn;
      }

      function renderRail() {
        const query = search.value.trim().toLowerCase();
        const match = item => !query || item.title.toLowerCase().includes(query) || item.id.toLowerCase().includes(query);
        for (const [kind, btn] of tabButtons) {
          btn.setAttribute("aria-selected", String(kind === railSource));
          if (kind === "tabs") {
            const count = railData.tuiTabs.length;
            btn.textContent = count > 0 ? `TUI tabs (${count})` : "TUI tabs";
          }
        }
        const nodes = [];
        const addGroup = (heading, items, subtitleFor) => {
          const shown = items.filter(match);
          if (!shown.length && railSource === "all") return 0;
          const h = document.createElement("p");
          h.className = "studio-rail-section";
          h.textContent = heading;
          nodes.push(h, ...shown.map(it => makeRailRow(it, subtitleFor(it))));
          return shown.length;
        };
        const tabSet = new Set(railData.tuiTabs.map(it => it.id));
        if (railSource === "all") {
          const nTabs = addGroup("OPEN TUI TABS", railData.tuiTabs, () => "Open TUI tab");
          const nonTabHist = railData.history.filter(it => !tabSet.has(it.id));
          const nHist = addGroup("WORKSPACE HISTORY", nonTabHist, () => "Workspace history");
          const nArch = addGroup("ARCHIVED IN WORKSPACE", railData.archived, () => "Archived · Preview in Sessions");
          footer.textContent = railData.tuiTabs.length > 0
            ? `${nTabs} of ${railData.tuiTabs.length} open TUI tab(s) · ${nHist} history · ${nArch} archived.`
            : `${nHist} recent session(s) · ${nArch} archived.`;
        } else if (railSource === "tabs") {
          const nTabs = addGroup("OPEN TUI TABS", railData.tuiTabs, () => "Open TUI tab");
          footer.textContent = railData.tuiTabs.length > 0
            ? `${nTabs} of ${railData.tuiTabs.length} open TUI tab(s).`
            : "No active TUI tabs reported. Switch to All for workspace history.";
        } else {
          const nArch = addGroup("ARCHIVED IN WORKSPACE", railData.archived, () => "Archived · Preview in Sessions");
          footer.textContent = `${nArch} of ${railData.archived.length} archived session(s).`;
        }
        list.replaceChildren(...nodes);
        const cur = [...railData.tuiTabs, ...railData.history, ...railData.archived].find(x => x.id === root.sessionID);
        if (cur) convTitle.textContent = cur.title;
      }

      for (const [kind, label] of tabDefs) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.setAttribute("role", "tab");
        btn.textContent = label;
        btn.addEventListener("click", ev => {
          if (!ev.isTrusted) return;
          railSource = kind;
          renderRail();
        });
        tabButtons.set(kind, btn);
        tabBar.append(btn);
      }

      search.addEventListener("input", () => renderRail());
      syncRailActive = (activeId, nextTitle = "") => {
        for (const btn of list.querySelectorAll("button.studio-rail-item")) {
          btn.setAttribute("aria-current", String(btn.dataset.sessionId === activeId));
        }
        if (nextTitle) convTitle.textContent = nextTitle;
        else {
          const cur = [...railData.tuiTabs, ...railData.history, ...railData.archived].find(x => x.id === activeId);
          if (cur) convTitle.textContent = cur.title;
        }
      };

      syncRailManagerNav = (navActions = []) => {
        const syncSelected = () => {
          const selected = navActions.find(a => a.button.getAttribute("aria-selected") === "true");
          if (selected) inspTitle.textContent = selected.label;
        };
        for (const { button: panelBtn } of navActions) {
          panelBtn.addEventListener("click", () => queueMicrotask(syncSelected));
        }
        syncSelected();
      };

      refreshRail = async ({ wait = false } = {}) => {
        if (!alive() || document.hidden || rail.hidden) return;
        try {
          const data = await runLive(5, "", { wait });
          if (!alive() || !data || typeof data !== "object") return;
          railData = {
            tuiTabs: Array.isArray(data.tuiTabs) ? data.tuiTabs : [],
            history: Array.isArray(data.history) ? data.history : [],
            archived: Array.isArray(data.archived) ? data.archived : [],
            tuiStatus: typeof data.tuiStatus === "string" ? data.tuiStatus : "missing",
            workspace: typeof data.workspace === "string" ? data.workspace : "",
          };
          if (railData.workspace) projName.textContent = railData.workspace;
          renderRail();
        } catch {
          if (alive() && !railData.tuiTabs.length && !railData.history.length) {
            footer.textContent = "Could not load workspace sessions.";
          }
        }
      };
      let railTimer = null;
      const scheduleRailPoll = (delayMs = 5000) => {
        if (railTimer !== null) clearTimeout(railTimer);
        railTimer = null;
        if (!alive() || document.hidden) return;
        railTimer = setTimeout(async () => {
          railTimer = null;
          await refreshRail({ wait: false });
          if (alive() && !document.hidden) scheduleRailPoll(5000);
        }, delayMs);
      };
      document.addEventListener("visibilitychange", () => {
        if (document.hidden && railTimer !== null) {
          clearTimeout(railTimer);
          railTimer = null;
        } else if (!document.hidden && alive()) {
          scheduleRailPoll(500);
        }
      }, listenerOptions);
      scheduleRailPoll(4500);

      rail.append(railHead, search, tabBar, list, footer);

      const toggleRail = document.createElement("button");
      toggleRail.type = "button";
      toggleRail.id = "studio-toggle-rail";
      toggleRail.textContent = "Sessions";
      toggleRail.setAttribute("aria-pressed", "true");
      toggleRail.addEventListener("click", ev => {
        if (!ev.isTrusted) return;
        const hidden = rail.hidden = !rail.hidden;
        mainEl.dataset.railHidden = hidden ? "true" : "false";
        toggleRail.setAttribute("aria-pressed", String(!hidden));
      });
      const toggleSidebar = document.createElement("button");
      toggleSidebar.type = "button";
      toggleSidebar.id = "studio-toggle-sidebar";
      toggleSidebar.textContent = "Sidebar";
      toggleSidebar.setAttribute("aria-pressed", "false");
      toggleSidebar.addEventListener("click", ev => {
        if (!ev.isTrusted) return;
        if (mainEl.dataset.rightPane === "sidebar") applyLayout("focus", "none");
        else applyLayout("studio", "sidebar");
      });
      const toggleInspector = document.createElement("button");
      toggleInspector.type = "button";
      toggleInspector.id = "studio-toggle-inspector";
      toggleInspector.textContent = "Inspector";
      toggleInspector.setAttribute("aria-pressed", "true");
      toggleInspector.addEventListener("click", ev => {
        if (!ev.isTrusted) return;
        if (mainEl.dataset.rightPane === "inspector") applyLayout("focus", "none");
        else applyLayout("studio", "inspector");
      });

      mainEl.insertBefore(masthead, mainEl.firstChild);
      mainEl.insertBefore(reviewBar, masthead.nextSibling);
      mainEl.insertBefore(rail, chatChoice);
      mainEl.insertBefore(leftDivider, chatChoice);
      mainEl.insertBefore(rightDivider, tabs);
      mainEl.insertBefore(inspectorHead, tabs);
      chatChoice.insertBefore(convTitle, chatChoice.firstChild);
      chatChoice.insertBefore(toggleRail, viewStatus);
      chatChoice.insertBefore(toggleSidebar, viewStatus);
      chatChoice.insertBefore(toggleInspector, viewStatus);
      // Drop Original OpenCode switcher UI and manual Refresh transcript button in live Studio.
      chat.hidden = true;
      stock.hidden = true;
      refresh.hidden = true;

      if (livePanelsMod) {
        handleLivePanel = livePanelsMod.mountLiveStudioPanels({
          document, mainEl, status, alive, runLive, listenerOptions,
        });
        sessionSidebarApi = livePanelsMod.mountSessionSidebar({
          document, rail, beforeNode: footer, alive, runLive,
        });
        refreshSidebar = sessionSidebarApi.refresh;
      }

      applyLayout("studio", "inspector");
    }
  }

  chatChoice.hidden = false;
  mount.hidden = mount.inert = false;
  frameHost.hidden = frameHost.inert = true;
  viewStatus.textContent = "Chat is visible. Original OpenCode has not been opened.";
  controls();
  composer?.refresh();
  void load(true).finally(() => {
    if (refreshRail) void refreshRail({ wait: true }).finally(() => {
      if (refreshSidebar) void refreshSidebar();
      if (liveRail) scheduleChatPoll(2500);
    });
  });
  return Object.freeze({
    openSession: switchSession,
    refreshRail: () => { if (refreshRail) void refreshRail(); },
    syncManagerNav: navActions => syncRailManagerNav(navActions),
    handleLivePanel: kind => handleLivePanel?.(kind) === true,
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
      left[0] !== origin || left[1] !== right[1] || left[2] !== right[2] || location.pathname !== "/studio" ||
      location.search || navigator.serviceWorker?.controller) throw new TypeError();
  const isHttps = left[1] === "https";
  let invitation = location.hash.slice(1);
  history.replaceState(null, "", endpoint);
  if (word32.exec(invitation)?.[0] !== invitation) {
    launch.textContent = "Open the complete one-use Studio link printed in the launcher terminal.";
    return;
  }
  const enrollWindow = isHttps ? 180000 : 25000;
  const controller = new AbortController();
  const deadline = performance.now() + enrollWindow;
  const abort = () => controller.abort();
  const timer = setTimeout(abort, enrollWindow);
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
    let chatKey;
    const autoPanels = approval.dataset.autoPanels === "true";
    const session = chatChoice?.dataset.session;
    if (chatChoice) {
      const chat = document.getElementById("studio-open-chat");
      const stock = document.getElementById("studio-open-stock");
      if (!chat || !stock || /^ses[A-Za-z0-9_-]{1,125}$/u.exec(session)?.[0] !== session) throw new TypeError();
    }
    if (autoPanels && launch) launch.textContent = "Loading Studio modules…";
    const [chatModules, settings, livePanelsMod, terminal] = await Promise.all([
      chatChoice
        ? Promise.all([
            import("./web_studio_transcript.mjs"),
            ...(readOnly ? [] : [import("./web_studio_composer.mjs")]),
          ])
        : null,
      settingsMount ? import("./web_manager_settings_panel.mjs") : null,
      autoPanels ? import("./web_manager_live_panels.mjs") : null,
      terminalMount ? import("./web_manager_terminal_panel.mjs") : null,
    ]);
    current();
    if (terminal && ((!sendOnly && !autoPanels) || readOnly || !settingsMount || !chatChoice)) {
      throw new TypeError();
    }
    if (autoPanels && launch) launch.textContent = "Pairing secure workspace…";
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
    const tlsRetryAbort = new AbortController();
    let committedValue = null;
    let navLoadDone = false;
    let tlsPromptShown = false;
    let tlsHintTimer = null;
    let retryCooldownUntil = 0;
    const frameReady = new Promise((resolve, reject) => {
      const cleanup = () => {
        window.removeEventListener("message", onMessage);
        frame.removeEventListener("load", onLoad);
        controller.signal.removeEventListener("abort", onAbort);
      };
      const maybeResolve = () => {
        if (committedValue !== null && navLoadDone) {
          cleanup();
          resolve(committedValue);
        }
      };
      const onMessage = event => {
        if (event.origin === nativeOrigin && event.source === frame.contentWindow &&
            event.data?.slot === slot && typeof event.data?.commitment === "string" &&
            word32.exec(event.data.commitment)?.[0] === event.data.commitment) {
          committedValue = event.data.commitment;
          tlsRetryAbort.abort();
          maybeResolve();
        }
      };
      const onLoad = () => {
        navLoadDone = true;
        maybeResolve();
      };
      const onAbort = () => {
        cleanup();
        reject(new DOMException("aborted", "AbortError"));
      };
      if (controller.signal.aborted) {
        onAbort();
        return;
      }
      window.addEventListener("message", onMessage);
      frame.addEventListener("load", onLoad);
      controller.signal.addEventListener("abort", onAbort, { once: true });
    });
    frame.src = `${nativeOrigin}/oc-box/studio/frame`;
    frameHost.append(frame);
    if (isHttps) {
      const retryFrame = () => {
        if (controller.signal.aborted || tlsRetryAbort.signal.aborted ||
            committedValue !== null || frame.parentNode !== frameHost) return;
        const now = performance.now();
        if (now < retryCooldownUntil) return;
        retryCooldownUntil = now + 1500;
        navLoadDone = false;
        frame.src = `${nativeOrigin}/oc-box/studio/frame`;
      };
      tlsHintTimer = setTimeout(() => {
        if (controller.signal.aborted || tlsRetryAbort.signal.aborted ||
            committedValue !== null || !launch) return;
        tlsPromptShown = true;
        launch.replaceChildren();
        launch.append(document.createTextNode(
          "Self-signed HTTPS: accept the transient certificate on the sibling Studio origin, then return here. "
        ));
        const link = document.createElement("a");
        link.href = `${nativeOrigin}/oc-box/studio/tls-ready`;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = "1. Accept sibling certificate";
        const retryBtn = document.createElement("button");
        retryBtn.type = "button";
        retryBtn.textContent = "2. Retry Studio connection";
        retryBtn.addEventListener("click", event => {
          if (event && event.isTrusted === false) return;
          retryFrame();
        }, { signal: tlsRetryAbort.signal });
        launch.append(link, document.createTextNode(" "), retryBtn);
        window.addEventListener("focus", () => retryFrame(), { signal: tlsRetryAbort.signal });
      }, 2000);
    }
    let commitment;
    try {
      commitment = await frameReady;
    } finally {
      tlsRetryAbort.abort();
      if (tlsHintTimer !== null) clearTimeout(tlsHintTimer);
      if (tlsPromptShown && launch?.isConnected) {
        launch.textContent = "Linking the Studio workspace…";
      }
    }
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
      if (!approvalRequired) chatApi = offerChat(chatModules, chatKey, session, nativeOrigin, currentPage, false, false, autoPanels, livePanelsMod);
    }
    const mainEl = document.querySelector("main");
    if (mainEl && mainEl.dataset.studioRail !== "true" && typeof PointerEvent === "function") {
      const gutterAt = x => {
        if (window.innerWidth < 1120) return null;
        const mid = document.getElementById("studio-chat-choice")?.getBoundingClientRect();
        const right = tabs.getBoundingClientRect();
        if (mid && right.width > 0 && x >= mid.right - 5 && x <= right.left + 5) return "right";
        return null;
      };
      mainEl.addEventListener("pointermove", ev => {
        mainEl.style.cursor = gutterAt(ev.clientX) ? "col-resize" : "";
      });
      mainEl.addEventListener("pointerdown", ev => {
        if (!ev.isTrusted || ev.button !== 0 || !gutterAt(ev.clientX)) return;
        ev.preventDefault();
        const onMove = me => {
          if (!(me.buttons & 1)) { stop(); return; }
          const r = mainEl.getBoundingClientRect();
          const pct = Math.min(72, Math.max(28, ((me.clientX - r.left) / r.width) * 100));
          mainEl.style.setProperty("--studio-left", `${pct.toFixed(1)}%`);
        };
        const stop = () => {
          window.removeEventListener("pointermove", onMove);
          window.removeEventListener("pointerup", stop);
          window.removeEventListener("pointercancel", stop);
          window.removeEventListener("blur", stop);
        };
        window.addEventListener("pointermove", onMove);
        window.addEventListener("pointerup", stop);
        window.addEventListener("pointercancel", stop);
        window.addEventListener("blur", stop);
      });
      mainEl.addEventListener("dblclick", ev => {
        if (ev.isTrusted && gutterAt(ev.clientX)) mainEl.style.removeProperty("--studio-left");
      });
    }
    launch.textContent = autoPanels
      ? "Studio workspace verified. Loading panels…"
      : "Manager document verified. Type APPROVE in the launcher terminal, then select Show approved panels here.";
    offerApprovedPanels(view, currentPage, settingsView, approvalRequired
      ? () => { chatApi = offerChat(chatModules, chatKey, session, nativeOrigin, currentPage, readOnly, sendOnly); }
      : null, autoPanels, navActions => chatApi?.syncManagerNav?.(navActions),
    kind => chatApi?.handleLivePanel?.(kind) === true);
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

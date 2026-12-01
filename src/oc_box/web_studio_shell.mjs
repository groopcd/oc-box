import { createStudioComposerView } from "./web_studio_composer.mjs";
import { createStudioTranscriptView } from "./web_studio_transcript.mjs";

const mounted = new WeakSet();
const sessionIDPattern = /^ses[A-Za-z0-9_-]{1,125}$/u;
const activeAttribute = "data-first-party-studio";

function sameSelection(a, b) {
  return a !== null && b !== null && a.sessionID === b.sessionID &&
    a.generation === b.generation && a.writable === b.writable;
}

/**
 * Trusted bootstrap only, after the corresponding shell and Studio CSS are ready.
 * The controller synchronously supplies {sessionID, generation, writable} or
 * null, reads a bounded transcript for {sessionID, generation}, and may send
 * {sessionID, generation, text}. A writable selection requires an admitted
 * send function. The shell's selected conversation is a cross-check, not
 * authority, both for the native iframe and the iframe-free Studio chrome.
 *
 * Caller-owned: invalidation on observed route/document, visibility, owner or
 * admission changes; advance the generation even on away/back. Call invalidate()
 * and cancel the old scope before another present(). No shell event authorizes
 * either operation. The controller owns deadlines, revocation and cleanup.
 */
export function createStudioShellView(root, controller) {
  if (root?.id !== "web-shell" || mounted.has(root) ||
      typeof controller?.readSelection !== "function" ||
      typeof controller.readTranscript !== "function" ||
      (controller.send !== undefined && typeof controller.send !== "function")) return null;
  const document = root.ownerDocument;
  const window = document.defaultView;
  const guest = root.dataset.guestStudio === "";
  const standalone = root.dataset.namedStudio === "" || guest;
  const shell = standalone ? window?.ocBoxNamedStudioChrome : window?.ocBoxWebShell;
  const chat = root.querySelector(":scope > #workspace-content > #workspace-chat");
  const frame = chat?.querySelector(":scope > #native");
  const center = chat?.querySelector(":scope > #workspace-studio-center");
  const transcriptSlot = center?.querySelector(":scope > #workspace-studio-transcript");
  const composerSlot = center?.querySelector(":scope > #workspace-studio-composer");
  const actions = chat?.querySelector(":scope > .workspace-chat-head > .workspace-actions");
  if (document.getElementById("web-shell") !== root || !root.isConnected ||
      (standalone ? root.querySelector("iframe") : !frame || shell?.frame !== frame) ||
      shell?.version !== 1 ||
      typeof shell.selection !== "function" || !center?.hidden || !transcriptSlot || !composerSlot ||
      !composerSlot.hidden || transcriptSlot.hasChildNodes() || composerSlot.hasChildNodes() ||
      composerSlot.closest("form") || chat.hasAttribute(activeAttribute) ||
      window.getComputedStyle(center).getPropertyValue("--workspace-studio-style").trim() !== "ready") {
    return null;
  }
  const readSelection = controller.readSelection.bind(controller);
  const readTranscript = controller.readTranscript.bind(controller);
  const send = controller.send?.bind(controller);
  const nativeLabel = chat.getAttribute("aria-label");
  let binding = null;
  let visible = false;
  let transcriptReady = false;
  let reading = null;
  let highestGeneration = -1;

  // Only the iframe-free guest gets this control. It never makes a
  // selection or grants Send authority, and keeps its DOM identity on refresh.
  const refreshButton = guest && actions ? document.createElement("button") : null;
  const refreshStatus = refreshButton && document.createElement("span");
  if (refreshButton) {
    refreshButton.type = "button";
    refreshButton.className = "workspace-action";
    refreshButton.textContent = "Refresh transcript";
    refreshButton.setAttribute("aria-controls", transcriptSlot.id);
    refreshButton.hidden = true;
    refreshStatus.setAttribute("role", "status");
    actions.prepend(refreshButton, refreshStatus);
    refreshButton.addEventListener("click", event => {
      if (!event.isTrusted || chat.inert) return;
      const expected = selectedBinding();
      if (expected !== null) void refresh(expected, true);
    });
  }

  function current() {
    if (!root.isConnected || (standalone ? window.ocBoxNamedStudioChrome : window.ocBoxWebShell) !== shell ||
        !center.isConnected || document.hidden || chat.hidden ||
        (standalone ? root.querySelector("iframe") : frame.hidden)) return null;
    try {
      const { sessionID, generation, writable } = readSelection() ?? {};
      if (typeof sessionID === "string" && sessionIDPattern.test(sessionID) &&
          Number.isSafeInteger(generation) && generation >= 0 &&
          shell.selection()?.sessionID === sessionID) {
        return { sessionID, generation, writable: !!send && writable === true };
      }
    } catch { /* No controller or native detail enters the view. */ }
    return null;
  }

  function selectedBinding() {
    const expected = binding;
    if (expected === null || !sameSelection(expected, current()) || binding !== expected) return null;
    return expected;
  }

  function composerSelection() {
    const expected = transcriptReady && selectedBinding();
    return expected?.writable ? expected : null;
  }

  const transcript = createStudioTranscriptView(transcriptSlot, selectedBinding);
  const composer = send ? createStudioComposerView(composerSlot, composerSelection, action => {
    const expected = composerSelection();
    // Narrow layout drawers make the chat inert, not a different selection.
    if (chat.inert || expected === null || expected.sessionID !== action.sessionID ||
        expected.generation !== action.generation) return "refused";
    return send(action);
  }, { retainUncertainty: guest }) : null;
  mounted.add(root);

  function invalidate() {
    if (binding === null) return;
    binding = null; // Revoke the scope before clearing any DOM.
    visible = transcriptReady = false;
    if (refreshButton) {
      refreshButton.hidden = true;
      refreshStatus.textContent = "";
    }
    center.hidden = true;
    transcript.clear();
    composer?.clear();
    chat.removeAttribute(activeAttribute);
    if (nativeLabel === null) chat.removeAttribute("aria-label");
    else chat.setAttribute("aria-label", nativeLabel);
  }

  async function sample(ticket) {
    // Install the serialization token before invoking the controller.
    const task = Promise.resolve().then(() => pinnedRead(ticket));
    reading = task;
    if (refreshButton) refreshButton.disabled = true;
    let result = null;
    try { result = await task; }
    catch { /* Don't display upstream errors. */ }
    finally {
      reading = null;
      if (refreshButton) refreshButton.disabled = false;
    }
    return result;
  }

  function pinnedRead(ticket) {
    const expected = selectedBinding();
    if (expected?.sessionID === ticket.sessionID && expected.generation === ticket.generation) {
      return readTranscript(ticket);
    }
    return null;
  }

  function reveal(expected) {
    visible = true;
    if (transcriptReady) composer?.refresh();
    if (selectedBinding() !== expected) {
      if (binding === expected) invalidate();
      return false;
    }
    // On the ordinary page the fallback stays mounted with its original attributes.
    chat.setAttribute(activeAttribute, "");
    chat.setAttribute("aria-label", "Workspace conversation");
    center.hidden = false;
    if (refreshButton) refreshButton.hidden = false;
    return true;
  }

  async function present() {
    const next = current();
    if (sameSelection(binding, next)) return visible;
    invalidate();
    // Abort belongs to the controller. An explicit newer selection must
    // not be dropped if the previous canceled read is still unwinding.
    while (reading !== null) {
      try { await reading; } catch { /* The old observation is discarded. */ }
      if (!sameSelection(next, current())) return false;
      if (sameSelection(binding, next)) return visible;
    }
    if (next === null || next.generation <= highestGeneration) return false;
    binding = Object.freeze(next);
    highestGeneration = next.generation;
    const ticket = transcript.begin();
    if (ticket === null) {
      invalidate();
      return false;
    }
    const result = await sample(ticket);
    if (binding !== next) return false;
    transcriptReady = transcript.commit(ticket, result);
    if (!transcriptReady && !refreshButton) {
      invalidate();
      return false;
    }
    return reveal(next);
  }

  async function refresh(scope, explicit = false) {
    if (!visible || reading) return false;
    const expected = selectedBinding();
    if (expected === null || scope?.sessionID !== expected.sessionID ||
        scope.generation !== expected.generation) return false;
    const wasReady = transcriptReady;
    const ticket = wasReady ? transcript.beginRefresh() : transcript.begin();
    if (ticket === null) return false;
    if (explicit) refreshStatus.textContent = "Refreshing transcript…";
    const result = await sample(ticket);
    if (binding !== expected) return false;
    if (selectedBinding() !== expected) {
      if (binding === expected) invalidate();
      return false;
    }
    const updated = transcript.commit(ticket, result);
    if (explicit || refreshStatus?.textContent) {
      refreshStatus.textContent = updated ? "Transcript refreshed." :
        wasReady ? "Refresh unconfirmed; showing the previous transcript." : "Transcript unavailable.";
    }
    if (updated && !wasReady) {
      transcriptReady = true;
      composer?.refresh();
    }
    // A repeat observation never refreshes or focuses the separate composer.
    return updated;
  }

  return Object.freeze({ present, refresh: scope => refresh(scope), invalidate });
}

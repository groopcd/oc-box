import { createManagerTerminalHandoff } from "./web_manager_terminal_handoff.mjs";

const blank = "about:blank";
const features = "popup,width=800,height=480";
const sample = "0000000000000000";
const probeMs = 75;
const installed = new WeakSet();

function probe(fn) {
  try { return fn(); } catch { return null; }
}

function element(document, tag, copy = "") {
  const node = document.createElement(tag);
  if (copy) node.textContent = copy;
  return node;
}

function click(event, button, document) {
  return event instanceof document.defaultView.MouseEvent && event.isTrusted === true &&
    event.type === "click" && event.target === button && event.currentTarget === button &&
    button.ownerDocument === document && button.isConnected && !button.hidden && !button.disabled;
}

function key(event, input, document) {
  const view = document.defaultView;
  if ((event.isTrusted !== true && event.type !== "compositionend") || !input.contains(event.target) || !input.contains(event.currentTarget) ||
      input.ownerDocument !== document || !input.isConnected || !input.contains(document.activeElement) ||
      !document.hasFocus()) return false;
  if (event.type === "beforeinput") return event instanceof view.InputEvent;
  if (event.type === "compositionend") return event instanceof view.CompositionEvent;
  if (event.type === "paste" || event.type === "copy") return event instanceof view.ClipboardEvent;
  return event.type === "keydown" && event instanceof view.KeyboardEvent;
}

/**
 * Unserved experiment for one already-authorized, isolated manager document.
 * The host supplies observeManager and the original worker's transport; this
 * adapter cannot obtain an attempt, authenticate a child, or infer host
 * ownership. No popup handle, proof, input or layout API is exported to the
 * child. The parent installs the listeners in a resource-free initial blank.
 * Requires a trusted parent and no untrusted script on its origin. Same origin
 * is not a script isolation boundary. Do not add a child bootstrap URL.
 *
 * mountInput installs the manager's reviewed focused key/IME adapter for each
 * new surface lease. It supplies manager-realm bytes in the original event dispatch.
 * verifyDockResize checks the panel's exact drag, key, or sizing button intent.
 * onChange receives a snapshot of the sole arbiter, never a worker receipt.
 * A controlled return docks before closing. On passive loss, retire only our
 * held surface. Never infer physical closure or close a replacement.
 */
export function createManagerTerminalWindow(binding, {
  dockSlot, openButton, dockInput, observeManager, mountInput, verifyDockResize, onChange, send, paste, resize,
  singleLifetime = false,
} = {}) {
  const document = binding?.document;
  const parent = document?.defaultView;
  if (parent !== globalThis.window || parent?.top !== parent || parent?.document !== document ||
      parent?.origin !== binding?.origin || parent?.location.origin !== binding?.origin ||
      openButton?.localName !== "button" ||
      openButton.type !== "button" || [dockSlot, openButton, dockInput].some(
        node => node?.ownerDocument !== document || !node.isConnected,
      ) || new Set([dockSlot, openButton, dockInput]).size !== 3 ||
      dockSlot.contains(openButton) || dockSlot.contains(dockInput) ||
      [observeManager, mountInput, verifyDockResize, onChange, send, paste, resize].some(fn => typeof fn !== "function") ||
      installed.has(openButton)) throw new TypeError("An exact isolated manager terminal is required.");

  const dock = Object.freeze({ binding, document, slot: dockSlot, origin: binding.origin });
  const events = new AbortController();
  let dockBinding = null;
  let child = null;
  let pump = null;
  let stopped = false;
  let mayOpen = true;
  let state = "dock";
  let refocus = false;

  function manager() {
    return !stopped && parent.document === document && parent.location.origin === binding.origin &&
      parent.origin === binding.origin &&
      dockSlot.ownerDocument === document && dockSlot.isConnected && probe(observeManager) === binding
      ? binding : null;
  }

  function held(record) {
    return record.document.documentElement === record.root && record.document.body === record.body &&
      record.slot.ownerDocument === record.document && record.slot.parentNode === record.body &&
      record.toolbar.parentNode === record.body && record.ruler.parentNode === record.body &&
      [record.input, record.back].every(node => node.parentNode === record.toolbar);
  }

  function exact(record) {
    return probe(() => !record.window.closed && record.window.document === record.document &&
      record.window.origin === binding.origin && record.window.location.href === blank &&
      record.window.opener === null && record.document.defaultView === record.window && held(record)) === true;
  }

  function live(surface) {
    if (surface === dock) return manager() === binding ? dock : null;
    return child?.proof === surface && !child.departing && exact(child) ? surface : null;
  }

  function verify(surface, kind, event) {
    if (live(surface) !== surface) return false;
    const doc = surface.document;
    if (kind === "prepare") return surface === dock && click(event, openButton, document) &&
      parent.navigator.userActivation?.isActive === true;
    if (kind === "return") return surface !== dock && click(event, child.back, doc);
    if (kind === "input") return key(event, surface === dock ? dockInput : child.input, doc);
    if (kind === "dock-resize") return surface === dock && event instanceof parent.Event &&
      event.currentTarget?.ownerDocument === document && event.currentTarget.isConnected &&
      verifyDockResize(event) === true;
    return kind === "window-fit" && surface !== dock && event instanceof child.window.Event &&
      event.type === "resize" && event.target === child.window && event.currentTarget === child.window;
  }

  function measure(surface) {
    if (child?.proof !== surface || !exact(child)) return null;
    const slot = child.slot.getBoundingClientRect();
    const ruler = child.ruler.getBoundingClientRect();
    return [slot.width, slot.height, ruler.width / sample.length, ruler.height];
  }

  const flow = createManagerTerminalHandoff(binding, dock, {
    observeManager: manager, observeSurface: live, revokeSurface, verifyGesture: verify, measure,
    send, paste, resize,
    observePrepared: ticket => child?.proof.ticket === ticket && exact(child) ? child.proof : null,
    singleLifetime,
  });
  installed.add(openButton);
  const mount = dockSlot.firstElementChild;
  const screen = mount.firstElementChild;
  const dockBlockSize = screen.style.maxBlockSize;

  function disconnectDock() {
    const record = dockBinding;
    dockBinding = null;
    record?.events.abort();
    record?.disposeInput?.();
  }

  function disconnect() {
    const record = child;
    child = null;
    if (pump !== null) parent.clearInterval(pump);
    pump = null;
    record?.events.abort();
    record?.disposeInput?.();
  }

  function stop(reason) {
    if (stopped) return;
    stopped = true;
    state = reason;
    if (!singleLifetime) installed.delete(openButton);
    events.abort();
    disconnect();
    disconnectDock();
    flow.destroy();
  }

  function revokeSurface(surface) {
    const record = child;
    if (record?.proof !== surface || record.lease === null) return false;
    // Drop every browser-side capability of this document. Only retained DOM
    // references are used below, never the proxy's current document or close().
    record.lease = null;
    mayOpen = false;
    state = "surface-retiring";
    disconnect();
    if (!record.events.signal.aborted || !held(record) ||
        screen.parentNode !== mount || mount.childNodes.length !== 1) return false;
    screen.style.maxBlockSize = dockBlockSize;
    return true;
  }

  // Back from its own window, the terminal takes typing again, unless the user
  // is already somewhere else on this page.
  function refocusDock() {
    const held = document.activeElement;
    if (stopped || (held && held !== document.body && held !== openButton)) return;
    probe(() => dockInput.querySelector?.("textarea")?.focus({ preventScroll: true }));
  }

  function view() {
    const snapshot = flow.view();
    if (snapshot === null) {
      stop(state === "window" || state === "surface-retiring" ? "window-unverified" : "unavailable");
      return null;
    }
    if (state === "surface-retiring") state = "dock-surface-retired";
    if (snapshot.docked && dockBinding === null) {
      const record = { events: new AbortController(), disposeInput: null };
      dockBinding = record;
      try { record.disposeInput = bindInput(dockInput, snapshot.lease, record.events); }
      catch {
        stop("unavailable");
        dockInput.replaceChildren();
        return null;
      }
      if (flow.lease() !== snapshot.lease) {
        stop("unavailable");
        return null;
      }
    }
    return Object.freeze({ ...snapshot, windowState: state, mayOpen });
  }

  function notify(issue, previousState) {
    const snapshot = view();
    if (state !== previousState) onChange(snapshot, issue);
    // Focus only after this turn: onChange first shows the dock's input again.
    // Firefox can ignore focus until the closing window is gone, so ask twice.
    if (refocus && dockBinding !== null) {
      refocus = false;
      for (const delay of [0, 150]) parent.setTimeout(refocusDock, delay);
    }
  }

  function watch(update, kind) {
    const previousState = state;
    const result = update();
    if (result === false) {
      // Rechecking a refused gesture or fit may have retired the popup.
      if (!stopped) notify(null, previousState);
      return false;
    }
    notify();
    void result.then(accepted => notify(accepted ? null : `${kind}-unverified`));
    return true;
  }

  function closeExact(record) {
    // At most the exact still-current inert document, never a replacement.
    return !record.departing && exact(record) && probe(() => {
      record.window.close();
      return record.window.closed === true;
    }) === true;
  }

  function settleReturn(record, event) {
    if (record !== child) return;
    const previousState = state;
    if (!flow.returnToDock(record.lease, event)) {
      notify(null, previousState);
      return;
    }
    screen.style.maxBlockSize = dockBlockSize;
    disconnect();
    mayOpen = closeExact(record);
    state = mayOpen ? "dock" : "dock-window-unverified";
    notify();
  }

  function bindInput(input, lease, { signal }) {
    const dispose = mountInput(input, Object.freeze({
      signal,
      input: (event, bytes) => !signal.aborted &&
        watch(() => flow.input(lease, event, bytes, notify), event.type === "paste" ? "paste" : "input"),
      copy: event => (signal.aborted ? "" : flow.copy(lease, event)),
    }));
    if (typeof dispose !== "function") throw new TypeError("Reviewed terminal input is required.");
    const clear = () => {
      probe(dispose);
      input.replaceChildren();
    };
    if (signal.aborted) {
      clear();
      throw new TypeError("The terminal input lease is unavailable.");
    }
    return clear;
  }

  function makeChild(window, ticket) {
    return probe(() => {
      const doc = window.document;
      if (window.closed || window.origin !== binding.origin || window.location.href !== blank ||
          window.opener !== parent || doc === document || doc.defaultView !== window ||
          !doc.head || !doc.body || doc.head.hasChildNodes() || doc.body.hasChildNodes()) return null;
      window.opener = null;
      if (window.opener !== null) return null;
      doc.title = "Studio session terminal";
      const toolbar = element(doc, "div");
      const back = element(doc, "button", "Return to dock and close window");
      back.type = "button";
      const input = element(doc, "div");
      const slot = element(doc, "div");
      const ruler = element(doc, "span", sample);
      ruler.setAttribute("aria-hidden", "true");
      Object.assign(doc.body.style, {
        margin: "0", height: "100dvh", display: "grid", gridTemplateRows: "auto minmax(0, 1fr)",
        ...(!singleLifetime ? {
          background: "#0a111b", color: "#e5edf5",
          fontFamily: "system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif",
        } : {}),
      });
      Object.assign(toolbar.style, {
        display: "flex", gap: "0.5rem", alignItems: "center",
        ...(!singleLifetime ? {
          padding: "6px 10px", background: "#0e1824", borderBottom: "1px solid #243447",
        } : {}),
      });
      if (!singleLifetime) {
        Object.assign(back.style, {
          background: "#122131", color: "#e5edf5", border: "1px solid #315367",
          borderRadius: "6px", padding: "4px 10px", cursor: "pointer", fontSize: "12.5px",
        });
        Object.assign(input.style, {
          position: "fixed", width: "1px", height: "1px", opacity: "0",
          overflow: "hidden", pointerEvents: "none",
        });
        Object.assign(slot.style, {
          overflow: "hidden", background: "#060b12", padding: "6px 8px",
          cursor: "text", boxSizing: "border-box",
        });
      } else {
        slot.style.overflow = "auto";
      }
      Object.assign(ruler.style, {
        visibility: "hidden", position: "absolute", whiteSpace: "pre",
        fontFamily: "monospace", fontSize: "0.875rem", lineHeight: "1.25", fontVariantLigatures: "none",
      });
      toolbar.append(back, input);
      doc.body.append(toolbar, slot, ruler);
      const proof = Object.freeze({ binding, origin: binding.origin, document: doc, slot, ticket });
      return {
        window, document: doc, root: doc.documentElement, body: doc.body,
        toolbar, back, input, slot, ruler, proof, events: new AbortController(),
        lease: null, departing: false, disposeInput: null,
      };
    });
  }

  function open(event) {
    if (stopped || !mayOpen || child !== null || !click(event, openButton, document)) return;
    const ticket = flow.prepare(flow.lease(), event);
    if (ticket === null || parent.navigator.userActivation?.isActive !== true) {
      if (ticket !== null) flow.blocked(ticket);
      return;
    }
    let popup;
    try { popup = parent.open(blank, "_blank", features); }
    catch {
      flow.blocked(ticket);
      mayOpen = false;
      state = "dock-window-unverified";
      notify();
      return;
    }
    if (popup === null) {
      flow.blocked(ticket);
      state = "blocked";
      notify();
      return;
    }
    const record = makeChild(popup, ticket);
    if (record === null || !exact(record)) {
      flow.blocked(ticket);
      mayOpen = false;
      state = "dock-window-unverified";
      notify();
      return;
    }
    child = record;
    record.lease = flow.move(ticket);
    if (record.lease === null) {
      disconnect();
      mayOpen = closeExact(record);
      if (flow.lease() === null) stop("window-unverified");
      else state = "dock-window-unverified";
      notify();
      return;
    }
    screen.style.maxBlockSize = "none";
    state = "window";
    refocus = !singleLifetime;
    disconnectDock();
    if (stopped || child !== record) return;
    const signal = record.events.signal;
    try { record.disposeInput = bindInput(record.input, record.lease, record.events); }
    catch {
      destroy();
      record.input.replaceChildren();
      notify();
      return;
    }
    record.back.addEventListener("click", event => settleReturn(record, event), { signal });
    if (!singleLifetime) {
      const focusInput = () => {
        try { record.input.querySelector?.("textarea")?.focus({ preventScroll: true }); } catch { /* ignore */ }
      };
      record.slot.addEventListener("pointerdown", focusInput, { signal });
      record.slot.addEventListener("click", focusInput, { signal });
      // A middle-click paste goes to what has focus: keep that the input box.
      record.slot.addEventListener("mousedown", event => {
        if (event.button !== 1) return;
        event.preventDefault();
        focusInput();
      }, { signal });
      record.window.addEventListener("focus", focusInput, { signal });
      focusInput();
    }
    record.window.addEventListener("resize", event => {
      const previousState = state;
      if (!flow.windowResized(record.lease, event)) notify(null, previousState);
    }, { signal });
    record.window.addEventListener("pagehide", event => {
      if (event.isTrusted && child === record) {
        record.departing = true;
        notify();
      }
    }, { signal });
    // No resize is produced by a frame. Service only intents admitted by the
    // move or a native size event, one timer and at most one worker update.
    pump = parent.setInterval(() => {
      if (child !== record) return;
      const snapshot = view();
      if (child === record && snapshot?.lease === record.lease) {
        watch(() => flow.flushFit(record.lease), "resize");
      } else notify();
    }, probeMs);
    notify();
  }

  if (view() === null) throw new TypeError("Reviewed terminal input is unavailable.");
  openButton.addEventListener("click", open, { signal: events.signal });
  function destroy() {
    const record = child;
    stop("unavailable");
    if (record !== null) closeExact(record);
  }
  parent.addEventListener("pagehide", event => {
    if (event.isTrusted) {
      destroy();
      notify();
    }
  }, { signal: events.signal });
  return Object.freeze({
    reportViewport(...args) {
      const painted = flow.reportViewport(...args);
      notify();
      return painted;
    },
    view,
    resizeDock: (lease, event, columns, rows) => watch(() => flow.resizeDock(lease, event, columns, rows), "resize"),
    fitDock: (lease, columns, rows) => watch(() => flow.fitDock(lease, columns, rows), "resize"),
    destroy,
  });
}

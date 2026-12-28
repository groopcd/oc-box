import { maxColumns, maxRows, viewportByteLimit } from "./web_manager_terminal_viewport.mjs";
import { createManagerTerminalWindow } from "./web_manager_terminal_window.mjs";
import { readManagerEnrollmentSlot } from "./web_manager_read_panels.mjs";

// The injected transport enforces wire bounds and supervises the host worker.
const columnsDefault = 80;
const rowsDefault = 24;
const arrowSteps = new Map([
  ["ArrowLeft", [-1, 0]], ["ArrowRight", [1, 0]], ["ArrowUp", [0, -1]], ["ArrowDown", [0, 1]],
]);
const pendingStates = ["new", "opening", "local-client"];
const reasons = {
  detached: "Detach was reported.",
  idle: "The terminal closed after 30 minutes without typing or pasting.",
  "authorization-lost": "The original host authorization is no longer valid.",
  "client-exited": "The local client exited.",
  "client-unavailable": "The local client became unavailable.",
  "client-launch": "The local client could not start.",
  "client-contract": "The existing-client contract could not be verified.",
  "trusted-path-exposure": "The selected project did not pass host checks.",
  "workspace-missing": "The selected workspace is unavailable.",
  "unsupported-version": "This native version does not support the attachment.",
  "workspace-not-running": "An already-running workspace is required.",
  "workspace-identity": "The workspace identity could not be verified.",
  "workspace-mount": "The workspace mount could not be verified.",
  "workspace-ownership": "The workspace ownership could not be verified.",
  "owner-unavailable": "An existing private owner is required.",
  "owner-mismatch": "The private owner does not match the selected target.",
  "workspace-validation": "The workspace or private service could not be verified.",
  "invalid-session": "The selected session is invalid.",
  "session-unavailable": "The selected existing session is unavailable.",
  "session-scope": "The session does not match the workspace scope.",
  "invalid-mode": "The existing-only attachment mode was refused.",
  "client-build": "The local client could not be prepared.",
};
const localClient = "The host spawned a local terminal client. Native readiness and controller ownership are not verified.";
const retirementUnknown = "Local retirement was not verified. Check on the host before requesting another attachment.";
const attachmentSpent = "No further terminal attachment is available for this workspace run.";
const windowNotices = {
  window: "The same terminal is in a separate window. Return there to dock it.",
  blocked: "The browser blocked the new window. The docked terminal is still available.",
  "dock-surface-retired": "The old terminal surface is retired. The same terminal is back in the dock.",
  "dock-window-unverified": "The terminal is docked. The separate window could not be verified.",
};
const mounted = new WeakSet();

function dataValue(record, key) {
  const field = Object.getOwnPropertyDescriptor(record, key);
  if (!field?.enumerable || !Object.hasOwn(field, "value")) throw new TypeError();
  return field.value;
}

function checkedStatus(raw, final) {
  if (!raw || typeof raw !== "object") throw new TypeError();
  const proto = Object.getPrototypeOf(raw);
  if ((proto !== Object.prototype && proto !== null) || Reflect.ownKeys(raw).length !== 3) throw new TypeError();
  const state = dataValue(raw, "state");
  const reason = dataValue(raw, "reason");
  const cleanup = dataValue(raw, "local_cleanup_confirmed");
  if (final) {
    if (state !== "retired" || typeof reason !== "string" || !Object.hasOwn(reasons, reason) ||
        typeof cleanup !== "boolean") throw new TypeError();
  } else if (!pendingStates.includes(state) || reason !== null || cleanup !== null) {
    throw new TypeError();
  }
  return { state, reason, cleanup };
}

function retirementCopy({ reason, cleanup }, singleLifetime = false) {
  if (singleLifetime && reason === "detached") throw new TypeError();
  const known = "The host confirmed local client cleanup only. Native controller release was not verified.";
  if (!singleLifetime) {
    const reopen = reason === "idle" ? " Request a terminal attachment to reopen it." : "";
    return `${reasons[reason]} ${cleanup ? known : retirementUnknown}${reopen}`;
  }
  const local = cleanup ? known : "Local terminal cleanup was not verified.";
  return `${reasons[reason]} ${local} ${attachmentSpent}`;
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
    if (event.isTrusted === true && !node.disabled && !node.hidden) action(event);
  });
  return node;
}

function dimension(document, label, initial, maximum) {
  const field = element(document, "label", "workspace-manager-field");
  const input = element(document, "input");
  input.type = "number";
  input.min = "1";
  input.max = String(maximum);
  input.step = "1";
  input.value = String(initial);
  input.autocomplete = "off";
  field.append(element(document, "span", "", label), input);
  return [field, input];
}

const validSize = (value, max) => Number.isInteger(value) && value >= 1 && value <= max;
const boundSize = (value, max) => Math.min(max, Math.max(1, value));

/**
 * Mount once in a dedicated empty div in the isolated manager. This is a
 * single-use controller attempt; the adapter owns the exact already-selected
 * scope and independently obtained host approval. No browser identity, target
 * or approval fields go on the wire through this API.
 *
 * - requestAttach({signal, viewportByteLimit, reportStatus, reportViewport}) starts one
 *   host-review request and observes it through retirement. reportStatus takes
 *   nonterminal ManagerTerminal status ({state, reason, local_cleanup_confirmed}).
 *   Call reportViewport(sequence, revision, frame) synchronously after
 *   local-client, using only decoded compact UTF-8 JSON TerminalViewport from
 *   the exact authorized ManagerTerminalView. Bound bytes before decoding,
 *   deliver one frame at a time, and recheck authority at publication. The
 *   attempt starts at revision 0 (80×24); strictly increasing positive safe
 *   integer sequences are assigned by the host across all revisions.
 *   Resolve with the exact retired status, or literal null for verified
 *   non-admission (no worker status published). Reject on loss. Signal abort
 *   requests fencing/revocation, not a retirement receipt; a verified final
 *   receipt can still arrive. The supervisor owns idle checks and cleanup.
 * - send(Uint8Array, {signal}) returns the host's literal boolean, and so does
 *   paste(Uint8Array, {signal}), whose text the host sanitizes and brackets.
 *   resize(columns, rows, {revision, signal}) binds the currently projected
 *   revision and returns the host's next consecutive integer revision only after the
 *   exact view's local resize succeeds, or refuses. Deliver that ack before
 *   publishing frames for its revision, with no older revision after it.
 *   The panel requires a new projected frame at the acknowledged geometry
 *   before restoring display/input. Neither operation proves native readiness.
 *   The same arbiter gates dock and pop-out; a move is not a host operation.
 *   No replay or auto-reconnect. A reconnect needs a fresh
 *   host-reviewed attachment, not reuse of this consumed panel.
 * - detach({signal}) requests retirement of the exact attempt (including a
 *   pending host review, or after observation was fenced) and returns its
 *   verified retired status. It never sends terminal input. With explicit
 *   singleLifetime: true, omit detach. The transport must independently
 *   enforce the one-attachment policy and refusal of detach and Ctrl-].
 * - mountInput(surface, {input, copy, signal}) mounts a fresh reviewed user-input
 *   adapter for each active surface lease, with listeners tied to signal.
 *   Returns a synchronous disposer. It receives no viewport or output, except
 *   that copy(event), inside a copy handler, returns the user's selection. Call
 *   input(event, Uint8Array) synchronously inside a focused native keyboard,
 *   text, compositionend or paste handler. The clipboard is only what the
 *   user's own paste gesture carries. No password UI, implicit commands,
 *   auto-replies, recording, or programmatic input. The output renderer has no
 *   input path.
 *
 * Use show("terminals"|null) for view changes, destroy() on unmount or scope
 * loss. Leaving aborts pending transport and discards late results; it is not
 * evidence of retirement. The host enforces lifetime, I/O bounds, settlement,
 * backpressure and binding independently of the browser.
 */
export function createManagerTerminalPanel(mount, {
  requestAttach, send, paste, resize, detach, mountInput, singleLifetime = false,
} = {}) {
  if (mount?.localName !== "div" || mount.hasChildNodes() || mounted.has(mount) ||
      typeof singleLifetime !== "boolean" ||
      (singleLifetime ? detach !== undefined : typeof detach !== "function") ||
      [requestAttach, send, paste, resize, mountInput].some(adapter => typeof adapter !== "function")) {
    throw new TypeError("Manager terminal requires an empty mount, scoped transport, and reviewed input.");
  }
  mounted.add(mount);
  const document = mount.ownerDocument;
  const cleanupUnknown = singleLifetime
    ? `Local terminal cleanup was not verified. ${attachmentSpent}` : retirementUnknown;
  let active = null;
  let attempt = null;
  let spent = false;
  let destroyed = false;
  let notice = "No terminal attachment requested.";
  let updateNotice = "";

  function current(own) {
    if (attempt !== own || active !== own.panel) return false;
    if (own.panel.root.parentNode === mount) return true;
    finish(own, cleanupUnknown);
    return false;
  }

  // The browser keeps Ctrl+W, which shells use to delete a word, so the tab asks
  // before it closes or reloads under an open terminal.
  const askFirst = event => event.preventDefault();

  function sync() {
    const open = attempt?.phase === "local-client" && !attempt.fenced;
    document.defaultView?.[open ? "addEventListener" : "removeEventListener"]?.("beforeunload", askFirst);
    if (active === null) return;
    const view = attempt?.view;
    const projected = view?.docked && view.displayed;
    active.attach.disabled = spent;
    if (active.detach !== null) {
      active.detach.hidden = attempt === null;
      active.detach.disabled = active.detach.hidden || attempt.phase === "detaching";
      if (attempt !== null && attempt.phase !== "detaching") {
        const label = attempt.phase === "local-client" ? "Detach local client" : "Withdraw attachment request";
        if (active.detach.textContent !== label) active.detach.textContent = label;
      }
    }
    // A resize keeps the previous frame and keyboard focus; typed keys wait for it.
    const usable = projected || (view?.docked && view.operation === "resize");
    active.inputSurface.hidden = !usable;
    const dockHidden = !usable;
    active.dock.hidden = active.hint.hidden = dockHidden;
    if (active.exact) active.exact.hidden = dockHidden;
    const resizeDisabled = !projected || view.operation !== null;
    if (active.resize) active.resize.disabled = resizeDisabled;
    if (active.columns) active.columns.disabled = resizeDisabled;
    if (active.rows) active.rows.disabled = resizeDisabled;
    active.openWindow.hidden = view?.docked === false;
    active.openWindow.disabled = resizeDisabled || !view.mayOpen;
    // Keep keyboard focus while a resize waits for acknowledgment and its frame.
    active.grip.setAttribute("aria-disabled", String(resizeDisabled));
    active.grip.style.cursor = resizeDisabled ? "default" : "nwse-resize";
    if (resizeDisabled || (active.drag !== null && active.drag.ready.lease !== view.lease)) cancelDrag(active);
    if (active.notice.textContent !== notice) active.notice.textContent = notice;
    if (active.updateNotice.textContent !== updateNotice) active.updateNotice.textContent = updateNotice;
    const windowNotice = windowNotices[view?.windowState] ?? "";
    if (active.windowNotice.textContent !== windowNotice) active.windowNotice.textContent = windowNotice;
  }

  function closeDisplay(own) {
    const surface = own.surface;
    own.surface = own.view = null;
    cancelDrag(own.panel);
    surface?.destroy();
  }

  const reattachMode = !singleLifetime && mount.dataset?.reattach === "true";

  function finish(own, copy, { reattachable = false } = {}) {
    if (attempt !== own) return;
    attempt = null;
    if ((reattachable || reattachMode) && !singleLifetime && mount.dataset?.reattach === "true") spent = false;
    notice = copy;
    updateNotice = "";
    closeDisplay(own);
    own.lifecycle.abort();
    own.detaching?.abort();
    sync();
  }

  function fence(own, copy, updateCopy = "") {
    if (!current(own) || own.fenced || own.phase === "detaching") return;
    own.fenced = true;
    if (reattachMode) spent = false;
    notice = `${copy} ${cleanupUnknown}`;
    updateNotice = updateCopy;
    closeDisplay(own);
    own.lifecycle.abort();
    // Neither display disposal nor an abort proves local retirement.
    sync();
  }

  function unavailable(own) {
    fence(own, "Terminal transport or display became unavailable.");
  }

  function showView(own, view, issue) {
    if (attempt !== own || own.phase !== "local-client" || own.fenced) return;
    if (view === null) {
      if (issue === "paste-unverified") {
        fence(own, "Terminal updates were fenced.", "Part of the paste may have reached the shell. " +
          "Do not paste again yet: request the terminal again and press Ctrl+C first.");
      } else if (issue === "input-unverified" || issue === "resize-unverified") {
        const input = singleLifetime ? "Do not replay it. Check on the host." : "Do not replay it; detach or check on the host.";
        const resize = singleLifetime ? "Check on the host." : "Detach or check on the host.";
        fence(own, "Terminal updates were fenced.", issue === "input-unverified"
          ? `Input delivery was not verified. ${input}`
          : `Local resize was not verified. ${resize}`);
      } else unavailable(own);
      return;
    }
    const previous = own.view;
    own.view = view;
    if (issue === "busy") {
      updateNotice = "Another input or resize is pending. No new update was queued.";
    } else if (issue === "invalid-input") {
      updateNotice = "Terminal input was not sent: expected a nonempty frame of at most 64 KiB.";
    } else if (issue === "detach-disabled") {
      updateNotice = "Terminal input was not sent: Ctrl-] would detach this client.";
    } else if (view.operation === "resize") {
      updateNotice = view.acknowledged ? "Host accepted local resize; waiting for its projected viewport."
        : "Waiting for host resize acknowledgment and a new viewport.";
    } else if (view.revision !== previous?.revision && view.revision !== 0) {
      if (own.panel.columns) own.panel.columns.value = String(view.columns);
      if (own.panel.rows) own.panel.rows.value = String(view.rows);
      updateNotice = `Local resize and viewport confirmed at ${view.columns} columns and ${view.rows} rows; ` +
        "native size was not verified.";
    } else if (view.operation === "input" && previous?.operation !== "input") updateNotice = "";
    sync();
    // Only the first display takes focus; a later resize must not steal it.
    if (reattachMode && view.docked && view.displayed && view.revision === 0 && !previous?.displayed) {
      own.panel.scheduleFit?.(60);
      own.panel.focusInput?.();
    }
  }

  function resizeReady(panel) {
    const own = attempt;
    if (active !== panel || own === null || !current(own) || own.fenced || own.phase !== "local-client" ||
        panel.dock.parentNode !== panel.root || panel.grip.parentNode !== panel.dock ||
        panel.screenMount.parentNode !== panel.dock || !panel.grip.isConnected || panel.dock.hidden) return null;
    const view = own.surface?.view();
    return view?.docked && view.displayed && view.operation === null ? { own, ...view } : null;
  }

  function resizeFrom(panel, event) {
    const ready = resizeReady(panel);
    if (ready === null) return;
    const columns = panel.columns.valueAsNumber;
    const rows = panel.rows.valueAsNumber;
    if (!validSize(columns, maxColumns) || !validSize(rows, maxRows)) {
      updateNotice = "Choose whole-number dimensions from 1–400 columns and 1–160 rows.";
      sync();
      return;
    }
    ready.own.surface.resizeDock(ready.lease, event, columns, rows);
  }

  function cancelDrag(panel) {
    const drag = panel.drag;
    if (drag === null) return;
    panel.drag = null;
    drag.cancel.abort();
    panel.preview.hidden = true;
    panel.preview.textContent = "";
    try {
      if (panel.grip.hasPointerCapture(drag.id)) panel.grip.releasePointerCapture(drag.id);
    } catch { /* The browser may already have retired the pointer. */ }
  }

  function sameResize(before, after) {
    return after !== null && before.own === after.own &&
      before.lease === after.lease && before.revision === after.revision;
  }

  function resizeChanged(ready, event, columns, rows) {
    if (columns !== ready.columns || rows !== ready.rows) {
      ready.own.surface.resizeDock(ready.lease, event, columns, rows);
    }
  }

  function wireGrip(panel) {
    const { grip, preview } = panel;
    const trusted = event => event.isTrusted === true && event.target === grip && event.currentTarget === grip;
    const focused = () => document.activeElement === grip;
    grip.addEventListener("pointerdown", event => {
      if (!trusted(event) || panel.drag !== null || event.isPrimary !== true || event.button !== 0 ||
          !Number.isFinite(event.clientX) || !Number.isFinite(event.clientY)) return;
      const ready = resizeReady(panel);
      if (ready === null) return;
      // Read fixed grid tracks only on explicit pointerdown. The first line's
      // width is columns × 1ch even if clipped by the dock, independent of text.
      const line = panel.screenMount.firstElementChild?.firstElementChild?.firstElementChild;
      if (line?.className !== "workspace-manager-terminal-line") return;
      const { width, height } = line.getBoundingClientRect();
      const columnWidth = width / ready.columns;
      if (!Number.isFinite(columnWidth) || columnWidth <= 0 || !Number.isFinite(height) || height <= 0) return;
      event.preventDefault();
      grip.focus({ preventScroll: true });
      if (!focused() || !sameResize(ready, resizeReady(panel))) return;
      try { grip.setPointerCapture(event.pointerId); } catch { return; }
      const cancel = new AbortController();
      panel.drag = {
        ready, id: event.pointerId, x: event.clientX, y: event.clientY,
        columnWidth, rowHeight: height, cancel,
      };
      for (const type of ["blur", "pagehide"]) {
        document.defaultView.addEventListener(type, () => cancelDrag(panel), { signal: cancel.signal });
      }
    });
    const track = event => {
      const drag = panel.drag;
      if (!trusted(event) || drag === null || event.pointerId !== drag.id) return;
      const commit = event.type === "pointerup";
      if (!focused() || !sameResize(drag.ready, resizeReady(panel)) || !grip.hasPointerCapture(drag.id) ||
          event.isPrimary !== true || (commit ? event.button !== 0 : !(event.buttons & 1)) ||
          !Number.isFinite(event.clientX) || !Number.isFinite(event.clientY)) {
        cancelDrag(panel);
        return;
      }
      const delta = (distance, unit) => Math.sign(distance) * Math.round(Math.abs(distance) / unit);
      const columns = boundSize(drag.ready.columns + delta(event.clientX - drag.x, drag.columnWidth), maxColumns);
      const rows = boundSize(drag.ready.rows + delta(event.clientY - drag.y, drag.rowHeight), maxRows);
      if (commit) {
        cancelDrag(panel);
        if (sameResize(drag.ready, resizeReady(panel))) resizeChanged(drag.ready, event, columns, rows);
        panel.focusInput?.(); // Typing continues in the terminal after a drag.
      } else {
        preview.textContent = `${columns} × ${rows}`;
        preview.hidden = false;
      }
    };
    grip.addEventListener("pointermove", track);
    grip.addEventListener("pointerup", track);
    for (const type of ["pointercancel", "lostpointercapture"]) {
      grip.addEventListener(type, event => {
        if (trusted(event) && event.pointerId === panel.drag?.id) cancelDrag(panel);
      });
    }
    grip.addEventListener("blur", () => cancelDrag(panel));
    grip.addEventListener("keydown", event => {
      if (!trusted(event) || !focused() || event.isComposing || event.altKey || event.ctrlKey || event.metaKey) return;
      if (event.key === "Escape" && panel.drag !== null) cancelDrag(panel);
      const step = arrowSteps.get(event.key);
      if (step === undefined) return;
      event.preventDefault();
      if (event.repeat || panel.drag !== null) return;
      const ready = resizeReady(panel);
      const cells = event.shiftKey ? 4 : 1;
      if (ready !== null) resizeChanged(ready, event,
        boundSize(ready.columns + step[0] * cells, maxColumns), boundSize(ready.rows + step[1] * cells, maxRows));
    });
    // Keyboard/assistive button activation exposes the non-drag alternative;
    // the click following a pointer gesture must not change focus or resize.
    grip.addEventListener("click", event => {
      if (!trusted(event) || event.detail !== 0 || resizeReady(panel) === null || !panel.exact) return;
      panel.exact.open = true;
      panel.columns?.focus();
    });
  }

  async function attachFrom(panel) {
    if (active !== panel || panel.root.parentNode !== mount || spent) return;
    spent = true;
    const own = {
      panel, phase: "request", lifecycle: new AbortController(), detaching: null,
      surface: null, view: null, fenced: false,
    };
    attempt = own;
    notice = "Requesting a terminal attachment from the host.";
    sync();
    const observing = () => current(own) && own.phase !== "detaching";
    const displaying = () => observing() && !own.fenced;
    function reportStatus(raw) {
      if (!displaying()) return;
      try {
        const { state } = checkedStatus(raw, false);
        if (!displaying()) return;
        if (pendingStates.indexOf(state) < pendingStates.indexOf(own.phase)) throw new TypeError();
        if (state === own.phase) return;
        own.phase = state;
        if (state === "local-client") {
          // Local identity only: transport remains bound to its original
          // reviewed target, and no part of this binding goes to the child.
          const binding = Object.freeze({ document, origin: document.defaultView.location.origin, attempt: own });
          own.surface = createManagerTerminalWindow(binding, {
            dockSlot: panel.screenMount, openButton: panel.openWindow, dockInput: panel.inputSurface,
            observeManager: () => displaying() && panel.dock.parentNode === panel.root &&
              panel.screenMount.parentNode === panel.dock && panel.inputSurface.parentNode === panel.root &&
              panel.root.contains(panel.openWindow) ? binding : null,
            mountInput, send, paste, resize, singleLifetime,
            verifyDockResize(event) {
              const control = event.currentTarget;
              if (control !== event.target) return false;
              if (panel.resize && control === panel.resize) return event.type === "click" && !control.disabled &&
                panel.exact?.parentNode === panel.root && panel.exact.contains(control);
              return control === panel.grip && document.activeElement === control &&
                (event.type === "pointerup" || (event.type === "keydown" && arrowSteps.has(event.key)));
            },
            onChange: (view, issue) => showView(own, view, issue),
          });
          if (!displaying()) {
            closeDisplay(own);
            return;
          }
          own.view = own.surface.view();
          if (own.view === null) throw new TypeError();
          notice = localClient;
        } else {
          notice = state === "new" ? "The host admitted this attachment; no local client has spawned."
            : "The host is opening the local client; native readiness is not verified.";
        }
        sync();
      } catch {
        if (displaying()) unavailable(own);
        else closeDisplay(own);
      }
    }
    function reportViewport(sequence, revision, frame) {
      if (!displaying()) return false;
      try {
        if (own.surface === null) throw new TypeError();
        return own.surface.reportViewport(sequence, revision, frame);
      } catch {
        unavailable(own);
        return false;
      }
    }
    try {
      const raw = await requestAttach(Object.freeze({
        signal: own.lifecycle.signal, viewportByteLimit, reportStatus, reportViewport,
      }));
      if (!observing()) return;
      const copy = raw === null && own.phase === "request" && !own.fenced
        ? "The host did not admit this terminal attachment."
        : retirementCopy(checkedStatus(raw, true), singleLifetime);
      if (observing()) finish(own, copy);
    } catch {
      if (observing()) unavailable(own);
    }
  }

  async function detachFrom(panel) {
    const own = attempt;
    if (active !== panel || own === null || !current(own) || own.phase === "detaching") return;
    const controller = new AbortController();
    own.detaching = controller;
    own.phase = "detaching";
    notice = "Requesting local retirement. Native controller release is not established.";
    updateNotice = "";
    closeDisplay(own);
    sync();
    if (!current(own)) return;
    try {
      const raw = await detach({ signal: controller.signal });
      if (!current(own)) return;
      const status = checkedStatus(raw, true);
      const copy = retirementCopy(status);
      if (current(own)) finish(own, copy, { reattachable: status.cleanup === true });
    } catch {
      if (current(own)) finish(own, retirementUnknown);
    }
  }

  function build() {
    const root = element(document, "section", "workspace-manager-card");
    const toolbar = element(document, "div", "workspace-manager-toolbar");
    const exact = reattachMode ? null : element(document, "details");
    const size = reattachMode ? null : element(document, "div", "workspace-manager-toolbar");
    const [columnField, columns] = reattachMode ? [null, null] : dimension(document, "Columns", columnsDefault, maxColumns);
    const [rowField, rows] = reattachMode ? [null, null] : dimension(document, "Rows", rowsDefault, maxRows);
    const status = element(document, "p");
    status.setAttribute("role", "status");
    const actionStatus = element(document, "p", "workspace-manager-terminal-action-status");
    actionStatus.setAttribute("role", "status");
    const windowNotice = element(document, "p", "workspace-manager-terminal-window-status");
    windowNotice.setAttribute("role", "status");
    const dock = element(document, "div", "workspace-manager-terminal-dock");
    Object.assign(dock.style, reattachMode
      ? { position: "relative", width: "100%", minWidth: "min(100%, 180px)", maxWidth: "100%" }
      : { position: "relative", width: "max-content", minWidth: "min(100%, 180px)", maxWidth: "100%" });
    const screenMount = element(document, "div");
    const grip = element(document, "button", "workspace-manager-terminal-resize-grip", "◢");
    grip.type = "button";
    grip.setAttribute("aria-label", "Resize terminal");
    grip.setAttribute("aria-keyshortcuts", "ArrowLeft ArrowRight ArrowUp ArrowDown Shift+ArrowLeft Shift+ArrowRight Shift+ArrowUp Shift+ArrowDown");
    grip.title = "Drag to resize, or focus and use the arrow keys. Hold Shift for larger steps. Enter opens exact sizing.";
    grip.setAttribute("aria-description", grip.title);
    Object.assign(grip.style, {
      display: "block", marginInlineStart: "auto", width: "32px", height: "32px",
      padding: "0", border: "1px solid currentColor", borderRadius: "4px", touchAction: "none", userSelect: "none",
    });
    const preview = element(document, "span", "workspace-manager-terminal-resize-preview");
    preview.setAttribute("aria-hidden", "true");
    Object.assign(preview.style, { position: "absolute", insetInlineEnd: "40px", bottom: "0", pointerEvents: "none" });
    preview.hidden = true;
    const hint = element(document, "small", "", "Drag the corner grip to resize, or focus it and use the arrow keys.");
    const inputSurface = element(document, "div", "workspace-manager-terminal-input");
    inputSurface.hidden = true;
    const panel = {
      root, exact, columns, rows, notice: status, updateNotice: actionStatus, windowNotice,
      dock, grip, preview, hint, drag: null, screenMount, inputSurface,
      observer: null, fitTimer: null, focusInput: null, scheduleFit: null,
    };
    wireGrip(panel);
    if (reattachMode) {
      const ruler = element(document, "span", "", "0000000000000000");
      ruler.setAttribute("aria-hidden", "true");
      Object.assign(ruler.style, {
        visibility: "hidden", position: "absolute", top: "0", left: "0", whiteSpace: "pre",
        fontFamily: "var(--workspace-mono, monospace)", fontSize: "0.875rem", lineHeight: "1.25",
        fontVariantLigatures: "none", pointerEvents: "none",
      });
      dock.append(ruler);
      const focusInput = () => {
        try { inputSurface.querySelector?.("textarea")?.focus({ preventScroll: true }); } catch { /* ignore */ }
      };
      panel.focusInput = focusInput;
      dock.addEventListener("pointerdown", event => {
        if (event.target === grip) return;
        focusInput();
      });
      dock.addEventListener("click", event => {
        if (event.target === grip) return;
        focusInput();
      });
      // A middle-click paste goes to what has focus: keep that the input box.
      dock.addEventListener("mousedown", event => {
        if (event.button !== 1 || event.target === grip) return;
        event.preventDefault();
        focusInput();
      });
      inputSurface.addEventListener("focusin", () => dock.classList.add("is-terminal-focused"));
      inputSurface.addEventListener("focusout", () => dock.classList.remove("is-terminal-focused"));
      Object.assign(screenMount.style, { minWidth: "0", width: "100%", height: "100%", overflow: "hidden" });
      const win = document.defaultView;
      const runFit = () => {
        panel.fitTimer = null;
        if (active !== panel || dock.hidden || mount.hidden) return;
        const ready = resizeReady(panel);
        if (ready === null) {
          // Typing or a resize is in flight: the pane's size still needs applying.
          const view = attempt?.surface?.view();
          if (view?.docked && view.operation !== null) panel.scheduleFit(120);
          return;
        }
        const line = screenMount.querySelector?.(".workspace-manager-terminal-line");
        const lRect = line?.getBoundingClientRect?.();
        const rRect = ruler.getBoundingClientRect();
        const cw = (lRect && lRect.width > 0 && ready.columns > 0) ? lRect.width / ready.columns : rRect.width / 16;
        const ch = (lRect && lRect.height > 0) ? lRect.height : rRect.height;
        if (!Number.isFinite(cw) || cw < 1 || !Number.isFinite(ch) || ch < 1) return;
        const cs = win?.getComputedStyle?.(dock);
        const padX = cs ? (parseFloat(cs.paddingLeft) || 0) + (parseFloat(cs.paddingRight) || 0) : 16;
        const padY = cs ? (parseFloat(cs.paddingTop) || 0) + (parseFloat(cs.paddingBottom) || 0) : 16;
        const paneCap = mount.clientWidth > 60 ? mount.clientWidth - 36 : dock.clientWidth;
        const availW = Math.max(cw * 20, Math.min(dock.clientWidth, paneCap) - padX - 2);
        const availH = Math.max(ch * 4, dock.clientHeight - padY - 2);
        const nextCols = boundSize(Math.floor(availW / cw), maxColumns);
        const nextRows = boundSize(Math.floor(availH / ch), maxRows);
        if (nextCols !== ready.columns || nextRows !== ready.rows) {
          ready.own.surface.fitDock?.(ready.lease, nextCols, nextRows);
        }
      };
      panel.scheduleFit = (delay = 140) => {
        if (!win) return;
        if (panel.fitTimer !== null) win.clearTimeout(panel.fitTimer);
        panel.fitTimer = win.setTimeout(runFit, delay);
      };
      if (typeof win?.ResizeObserver === "function") {
        panel.observer = new win.ResizeObserver(() => panel.scheduleFit(120));
        panel.observer.observe(dock);
        panel.observer.observe(mount);
      }
    }
    panel.attach = button(document, "Request terminal attachment", () => void attachFrom(panel));
    panel.detach = singleLifetime ? null : button(document, "Withdraw attachment request", () => void detachFrom(panel));
    panel.resize = reattachMode ? null : button(document, "Resize local client", event => resizeFrom(panel, event));
    panel.openWindow = element(document, "button", "workspace-manager-terminal-popout", "Open in new window");
    panel.openWindow.type = "button";
    toolbar.append(panel.attach);
    if (panel.detach !== null) toolbar.append(panel.detach);
    toolbar.append(panel.openWindow);
    if (!reattachMode) {
      size.append(columnField, rowField, panel.resize);
      exact.append(element(document, "summary", "", "Set exact size"), size);
    }
    dock.append(screenMount, grip, preview);
    const intro = element(document, "p", "",
      "This requests control of the host-selected existing session terminal. " +
      (singleLifetime ? "This workspace run permits one attachment, with no detach or reconnect. " : "") +
      "Do not enter passwords or other secrets here.");
    if (reattachMode) {
      root.append(element(document, "h3", "", "Existing session terminal"), intro,
        toolbar, status, actionStatus, windowNotice, inputSurface, dock, hint);
    } else {
      root.append(element(document, "h3", "", "Existing session terminal"), intro,
        toolbar, status, actionStatus, windowNotice, inputSurface, dock, hint, exact);
    }
    return panel;
  }

  function teardownPanel(panel) {
    if (!panel) return;
    panel.observer?.disconnect();
    panel.observer = null;
    if (panel.fitTimer !== null) {
      document.defaultView?.clearTimeout(panel.fitTimer);
      panel.fitTimer = null;
    }
  }

  function show(kind) {
    if (kind !== null && kind !== "terminals") throw new TypeError("Unknown terminal panel.");
    if (destroyed || (kind === null ? active === null : active !== null)) return;
    if (kind === null) {
      teardownPanel(active);
      active = null;
      mount.replaceChildren();
      if (attempt !== null) finish(attempt, cleanupUnknown);
    } else {
      active = build();
      mount.replaceChildren(active.root);
      sync();
    }
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    teardownPanel(active);
    active = null;
    mount.replaceChildren();
    if (attempt !== null) finish(attempt, cleanupUnknown);
  }

  return Object.freeze({ show, destroy });
}

const challengePath = "/oc-box/studio/terminal/challenge";
const socketPath = "/oc-box/studio/terminal";
const protocol = "oc-box.terminal.v1";
const requestHeader = 25;
const replyHeader = 9;
const inputLimit = 64 * 1024;
const connectMs = 70000; // Initial metadata, independent review, and local open.
const commandMs = 15000; // Above the host's own bounds, so a loaded computer does not close it.
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function proofWord(window, bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 32) throw new TypeError();
  return window.btoa(String.fromCharCode(...bytes)).replaceAll("+", "-")
    .replaceAll("/", "_").replace(/=$/u, "");
}

function counterAt(view, offset) {
  const value = Number(view.getBigUint64(offset));
  if (!Number.isSafeInteger(value)) throw new TypeError();
  return value;
}

/** One browser-standard WebSocket on this manager origin. No native endpoint or cookie. */
export function createManagerTerminalTransport(window, { sign, current, singleLifetime = true } = {}) {
  const origin = window.location.origin;
  if (!/^https?:\/\/manager\.[0-9a-f]{32}\.localhost:[1-9][0-9]{0,4}$/u.test(origin) ||
      typeof sign !== "function" || typeof current !== "function" ||
      typeof singleLifetime !== "boolean") throw new TypeError();
  const challengeURL = origin + challengePath;
  const socketURL = (origin.startsWith("https://") ? "wss://" : "ws://") +
    origin.slice(origin.indexOf("://") + 3) + socketPath;
  let spent = false;
  let stream = null;
  let serial = 0, revision = 0, sequence = 0, pending = null;

  function finish(stream, value, verified = false) {
    if (stream.closed) return;
    stream.closed = true;
    stream.abort.abort();
    window.clearTimeout(stream.timer);
    if (pending !== null) settle(false);
    stream.signal.removeEventListener("abort", stream.cancel);
    // Transport closure, never a detach command or evidence of remote release.
    try { stream.socket?.close(); } catch { /* No retry. */ }
    if (verified) stream.resolve(value);
    else stream.reject(new TypeError());
  }

  function settle(ok, value) {
    const command = pending;
    pending = null;
    window.clearTimeout(command.timer);
    command.signal.removeEventListener("abort", command.cancel);
    if (ok) command.resolve(value);
    else command.reject(new TypeError());
  }

  async function requestAttach({ signal, viewportByteLimit: limit, reportStatus, reportViewport }) {
    if (singleLifetime && spent) throw new TypeError();
    if (!singleLifetime && stream !== null && !stream.closed) finish(stream);
    if ((stream !== null && !stream.closed) ||
        !current() || signal.aborted || limit !== viewportByteLimit) throw new TypeError();
    spent = true;
    serial = 0;
    revision = 0;
    sequence = 0;
    const abort = new AbortController();
    const attempt = stream = { signal, abort, socket: null, opened: false, local: false, closed: false };
    const result = new Promise((resolve, reject) => {
      attempt.resolve = resolve;
      attempt.reject = reject;
    });
    const cancel = attempt.cancel = () => finish(attempt);
    signal.addEventListener("abort", cancel, { once: true });
    const listeners = { signal: abort.signal };
    attempt.timer = window.setTimeout(cancel, connectMs);
    const check = () => {
      if (attempt.closed || signal.aborted || !current() ||
          window.location.origin !== origin) throw new TypeError();
    };

    function receive(event) {
      try {
        check();
        if (!event.isTrusted || event.target !== attempt.socket || !attempt.opened ||
            !(event.data instanceof ArrayBuffer) || event.data.byteLength < replyHeader ||
            event.data.byteLength > replyHeader + 16 + limit) throw new TypeError();
        const view = new DataView(event.data);
        const payload = view.byteLength - replyHeader;
        if (view.getUint32(0) !== 0x4f4d5301 || view.getUint32(5) !== payload) throw new TypeError();
        const kind = view.getUint8(4);
        if (kind === 1 && payload === 0 && !attempt.local) {
          attempt.local = true;
          window.clearTimeout(attempt.timer); // No timer ends an open terminal.
          reportStatus({ state: "local-client", reason: null, local_cleanup_confirmed: null });
        } else if (kind === 2 && attempt.local && payload > 16 && payload <= 16 + limit) {
          const nextSequence = counterAt(view, replyHeader);
          const nextRevision = counterAt(view, replyHeader + 8);
          if (nextSequence <= sequence || nextRevision !== revision) throw new TypeError();
          sequence = nextSequence;
          // A viewport already in flight before a local resize does not answer it.
          if (pending?.kind !== 2 && reportViewport(nextSequence, nextRevision,
            JSON.parse(decoder.decode(new Uint8Array(event.data, replyHeader + 16)))) !== true) throw new TypeError();
        } else if ((kind === 3 || kind === 4) && pending !== null && attempt.local) {
          const command = pending;
          // Input (1) and paste (4) are acknowledged by 3, a resize (2) by 4.
          if (command.kind === 3 || kind !== (command.kind === 2 ? 4 : 3) || payload !== (kind === 3 ? 16 : 20) ||
              counterAt(view, replyHeader) !== command.serial) throw new TypeError();
          const observed = counterAt(view, replyHeader + 8);
          if (observed !== revision + (kind === 4 ? 1 : 0)) throw new TypeError();
          if (kind === 4 && (view.getUint16(replyHeader + 16) !== command.columns ||
              view.getUint16(replyHeader + 18) !== command.rows)) throw new TypeError();
          revision = observed;
          settle(true, kind === 3 ? true : revision);
        } else if (kind === 5 && payload > 9 && payload <= 73) {
          const cmdSerial = counterAt(view, replyHeader);
          const detachReply = !singleLifetime && pending?.kind === 3 && cmdSerial === pending.serial;
          if (cmdSerial !== 0 && !detachReply) throw new TypeError();
          const cleanup = view.getUint8(replyHeader + 8);
          const reason = decoder.decode(new Uint8Array(event.data, replyHeader + 9));
          if (cleanup > 1 || (singleLifetime && reason === "detached") ||
              !Object.hasOwn(reasons, reason)) throw new TypeError();
          const status = { state: "retired", reason, local_cleanup_confirmed: cleanup === 1 };
          if (detachReply) settle(true, status);
          finish(attempt, status, true);
        } else {
          throw new TypeError();
        }
      } catch { cancel(); }
    }

    // Install the promise's caller before any asynchronous cancellation can reject it.
    void (async () => {
      try {
        check();
        const challengeProof = await sign();
        check();
        if (!(challengeProof instanceof Uint8Array) || challengeProof.length !== 32) throw new TypeError();
        const response = await window.fetch(challengeURL, {
          method: "POST", credentials: "omit", mode: "same-origin", redirect: "error", cache: "no-store",
          referrerPolicy: "origin", signal: abort.signal,
          headers: { "Content-Type": "application/octet-stream" }, body: challengeProof,
        });
        const nonce = await readManagerEnrollmentSlot(response, challengeURL, check);
        const decoded = Uint8Array.from(window.atob(nonce.replaceAll("-", "+").replaceAll("_", "/") + "="),
          byte => byte.charCodeAt(0));
        const proof = await sign(decoded);
        check();
        const socket = attempt.socket = new window.WebSocket(socketURL, [
          protocol, `oc-box.proof.${nonce}.${proofWord(window, proof)}`,
        ]);
        socket.binaryType = "arraybuffer";
        socket.addEventListener("open", event => {
          if (!event.isTrusted || event.target !== socket || socket.protocol !== protocol ||
              socket.extensions !== "" || attempt.opened || !current()) cancel();
          else attempt.opened = true;
        }, listeners);
        socket.addEventListener("message", receive, listeners);
        socket.addEventListener("close", cancel, listeners);
        socket.addEventListener("error", cancel, listeners);
      } catch { cancel(); }
    })();
    return result;
  }

  function update(kind, body, signal, columns, rows) {
    if (!stream?.local || stream.closed || !current() || signal.aborted || pending !== null ||
        stream.socket.readyState !== window.WebSocket.OPEN || stream.socket.bufferedAmount !== 0 ||
        !Number.isSafeInteger(serial + 1)) return false;
    const record = new Uint8Array(requestHeader + body.length);
    const header = new DataView(record.buffer);
    header.setUint32(0, 0x4f4d5401);
    header.setUint8(4, kind);
    header.setBigUint64(5, BigInt(++serial));
    header.setBigUint64(13, BigInt(kind === 3 ? 0 : revision));
    header.setUint32(21, body.length);
    record.set(body, requestHeader);
    return new Promise((resolve, reject) => {
      // Never the stream's own listener: removing this one must leave that one.
      const cancel = (!singleLifetime && kind !== 3)
        ? () => { if (pending && pending.serial === serial) settle(false); }
        : () => stream.cancel();
      pending = { kind, serial, columns, rows, signal, resolve, reject, cancel,
        timer: window.setTimeout(stream.cancel, commandMs) };
      signal.addEventListener("abort", cancel, { once: true });
      try { stream.socket.send(record); } catch { stream.cancel(); }
    });
  }

  const transport = {
    requestAttach,
    send(bytes, { signal }) {
      if (!(bytes instanceof Uint8Array) || bytes.length === 0 || bytes.length > inputLimit ||
          (singleLifetime && bytes.includes(0x1d))) return false;
      return update(1, bytes, signal);
    },
    // The host removes control characters and brackets the text if asked for.
    paste(bytes, { signal }) {
      if (!(bytes instanceof Uint8Array) || bytes.length === 0 || bytes.length > inputLimit) return false;
      return update(4, bytes, signal);
    },
    resize(columns, rows, { revision: previous, signal }) {
      if (previous !== revision || !validSize(columns, maxColumns) || !validSize(rows, maxRows) ||
          !Number.isSafeInteger(revision + 1)) return false;
      const data = new Uint8Array(4);
      const view = new DataView(data.buffer);
      view.setUint16(0, columns);
      view.setUint16(2, rows);
      return update(2, data, signal, columns, rows);
    },
  };
  if (!singleLifetime) {
    transport.detach = ({ signal }) => {
      if (!stream || stream.closed || !current() || signal.aborted) return null;
      if (!stream.local) {
        stream.cancel();
        return null;
      }
      return update(3, new Uint8Array(0), signal);
    };
  }
  return Object.freeze(transport);
}

// xterm encoding. The modifier parameter is 1, plus Shift 1, Alt 2, Control 4.
const letterKeys = new Map([
  ["ArrowUp", "A"], ["ArrowDown", "B"], ["ArrowRight", "C"], ["ArrowLeft", "D"], ["Home", "H"], ["End", "F"],
  ["F1", "P"], ["F2", "Q"], ["F3", "R"], ["F4", "S"],
]);
const tildeKeys = new Map([
  ["Insert", 2], ["Delete", 3], ["PageUp", 5], ["PageDown", 6], ["F5", 15], ["F6", 17], ["F7", 18], ["F8", 19],
  ["F9", 20], ["F10", 21], ["F11", 23], ["F12", 24],
]);
const controlKeys = new Map([
  [" ", "\x00"], ["@", "\x00"], ["[", "\x1b"], ["\\", "\x1c"], ["]", "\x1d"], ["^", "\x1e"], ["_", "\x1f"],
  ["/", "\x1f"],
]);

/** The text a key press sends, or undefined to leave it to the browser and its text events. */
export function terminalKey(event, mac = false) {
  const { key, code, shiftKey: shift, altKey: alt, ctrlKey: control, metaKey: meta } = event;
  // Compositions, AltGr characters and the browser's own Command shortcuts.
  if (event.isComposing || meta || event.getModifierState?.("AltGraph")) return undefined;
  if (control && !shift && !alt && code === "BracketRight") return "\x1d";
  const modifiers = 1 + (shift ? 1 : 0) + (alt ? 2 : 0) + (control ? 4 : 0);
  const letter = letterKeys.get(key);
  if (letter !== undefined) {
    if (modifiers > 1) return `\x1b[1;${modifiers}${letter}`;
    return key.startsWith("F") ? `\x1bO${letter}` : `\x1b[${letter}`;
  }
  const number = tildeKeys.get(key);
  if (number !== undefined) {
    // Shift+Insert pastes, Control+Insert copies, Control+Page keys switch tabs.
    if ((key === "Insert" && (shift || control)) || (modifiers === 5 && key.startsWith("Page"))) return undefined;
    return modifiers > 1 ? `\x1b[${number};${modifiers}~` : `\x1b[${number}~`;
  }
  const escape = alt ? "\x1b" : "";
  if (key === "Enter") return `${escape}\r`;
  if (key === "Tab") return control || alt ? undefined : shift ? "\x1b[Z" : "\t";
  if (key === "Backspace") return `${escape}${control ? "\b" : "\x7f"}`;
  if (key === "Escape") return "\x1b";
  if (typeof key !== "string" || key.length !== 1) return undefined;
  if (control) {
    if (alt) return undefined; // AltGr, as Windows reports it.
    // A non-Latin layout keeps its Control letters by key position.
    const name = /^[a-z]$/iu.test(key) ? key
      : !/^[\x20-\x7e]$/u.test(key) && /^Key[A-Z]$/u.test(code) ? code[3] : "";
    if (!name) return controlKeys.get(key);
    // Control+V pastes; Control+Shift letters stay with the browser.
    return shift || name.toLowerCase() === "v" ? undefined
      : String.fromCharCode(name.toUpperCase().charCodeAt(0) - 64);
  }
  // Alt is Meta, except on macOS where Option types characters.
  return alt && !mac ? `\x1b${key}` : undefined;
}

export function mountTerminalInput(surface, { input, copy, signal }) {
  const control = element(surface.ownerDocument, "textarea");
  const mac = surface.ownerDocument.defaultView?.navigator?.platform?.startsWith("Mac") === true;
  control.setAttribute("aria-label", "Terminal input");
  control.autocomplete = "off";
  control.spellcheck = false;
  control.rows = 1;
  surface.append(control);
  const options = { signal };
  let composed = null; // What the user's own composition last showed.
  const commit = (event, text) => {
    if (typeof text === "string" && text.length > 0 && text.length <= inputLimit) input(event, encoder.encode(text));
  };
  control.addEventListener("keydown", event => {
    if (!event.isTrusted) return;
    const c = event.key?.toLowerCase() === "c" || (event.code === "KeyC" && !/^[a-z]$/iu.test(event.key));
    if (c && event.ctrlKey && event.shiftKey && !event.altKey && !event.metaKey) {
      event.preventDefault(); // The browser would open its developer tools.
      control.ownerDocument.execCommand("copy");
      return;
    }
    const text = terminalKey(event, mac);
    if (text !== undefined) {
      event.preventDefault();
      input(event, encoder.encode(text));
    }
  }, options);
  control.addEventListener("beforeinput", event => {
    // A composition (dead keys, input methods) must run undisturbed; only its
    // result is sent, from compositionend.
    if (event.isComposing || event.inputType === "insertCompositionText") {
      if (event.isTrusted) composed = event.data;
      return;
    }
    event.preventDefault();
    // Forward only typed text. No drop or autofill.
    if (event.isTrusted && event.inputType === "insertText" && event.dataTransfer == null) commit(event, event.data);
  }, options);
  control.addEventListener("compositionend", event => {
    // Chromium does not mark this event trusted, so it must repeat exactly what
    // the trusted events of this composition showed.
    if (event.data === composed) commit(event, event.data);
    composed = null;
    control.value = "";
  }, options);
  control.addEventListener("input", event => { if (!event.isComposing) control.value = ""; }, options);
  // Only the user's own paste gesture raises this event; the clipboard is never
  // read otherwise. Text over the limit is passed on short, to be refused aloud.
  control.addEventListener("paste", event => {
    event.preventDefault();
    const text = event.isTrusted ? event.clipboardData?.getData("text/plain") : "";
    if (text) input(event, encoder.encode(text.slice(0, inputLimit + 1)));
  }, options);
  control.addEventListener("drop", event => event.preventDefault(), options);
  // Ctrl+Shift+C, Ctrl+Insert, Command+C or the menu: the user's gesture only.
  control.addEventListener("copy", event => {
    const text = event.isTrusted ? copy(event) : "";
    if (!text) return;
    event.preventDefault();
    event.clipboardData.setData("text/plain", text);
  }, options);
  return () => { control.value = ""; control.remove(); };
}

export function mountApprovedManagerTerminal(mount, { sign, current }) {
  const document = mount.ownerDocument;
  const alive = () => mount.isConnected && document.getElementById("studio-terminal") === mount && current();
  const singleLifetime = mount.dataset.reattach !== "true";
  const transport = createManagerTerminalTransport(document.defaultView, {
    sign, current: alive, singleLifetime,
  });
  const panel = createManagerTerminalPanel(mount, {
    ...transport, singleLifetime, mountInput: mountTerminalInput,
  });
  return Object.freeze({
    show(visible) {
      mount.hidden = !visible;
      if (visible && alive()) panel.show("terminals");
    },
    destroy() { panel.destroy(); mount.hidden = true; },
  });
}

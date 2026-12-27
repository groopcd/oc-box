import { createManagerTerminalViewport, maxColumns, maxRows } from "./web_manager_terminal_viewport.mjs";

const prepareMs = 3000;
const maxInput = 64 * 1024;
const claimedAttempts = new WeakSet();
const byteLengthOf = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype), "byteLength",
).get;
const token = () => Object.freeze(Object.create(null));
const object = value => value !== null && typeof value === "object";
const counter = value => Number.isSafeInteger(value) && value >= 0 && !Object.is(value, -0);
// Plain text may share one delivery. Control keys keep their own, so a program
// can still tell Escape followed by a letter from Alt with that letter.
const printable = bytes => bytes.every(byte => byte >= 0x20 && byte !== 0x7f);

function probe(callback, ...args) {
  try { return callback(...args); } catch { return null; }
}

function sizeFor(metrics) {
  if (!Array.isArray(metrics) || metrics.length !== 4) return null;
  const [width, height, cellWidth, cellHeight] = metrics;
  if (![width, height].every(x => Number.isFinite(x) && x > 0 && x <= 1_000_000) ||
      ![cellWidth, cellHeight].every(x => Number.isFinite(x) && x >= 1 && x <= 1024)) return null;
  return [
    Math.max(1, Math.min(maxColumns, Math.floor(width / cellWidth))),
    Math.max(1, Math.min(maxRows, Math.floor(height / cellHeight))),
  ];
}

function inputEvent(event) {
  if (event?.type === "compositionend" || event?.type === "paste") return true;
  if (event?.type === "beforeinput") return event.inputType === "insertText" && event.dataTransfer == null;
  if (event?.type !== "keydown" || event.isComposing === true) return false;
  // By the letter typed, so Dvorak's Control+K is not Control+V; by position
  // only on a layout without Latin letters.
  if ((event.ctrlKey || event.metaKey) && (event.key === "v" || event.key === "V" ||
      (event.code === "KeyV" && !/^[\x20-\x7e]$/u.test(event.key)))) return false;
  return !(event.shiftKey && (event.code === "Insert" || event.key === "Insert"));
}

/**
 * Unserved reference component. The original manager owns this entire API,
 * the one viewport and the one already-approved terminal transport. It opens
 * no window, connects no child to a service, and does not attach or detach.
 *
 * Trusted browser evidence producers (not implemented here):
 * - observeManager() returns the exact frozen {origin, document, attempt}
 *   binding only while the original authorized view, selection and owner
 *   remain live. A surface is a frozen {binding, origin, document, slot}
 *   record. observeSurface(surface) returns that exact, currently verified
 *   document proof. On loss of the current child, revokeSurface(surface) must
 *   irrevocably disconnect that exact surface's handlers and return literal
 *   true only with its original slot still identified in the held document.
 *   The arbiter removes and adopts the exact viewport only after revoking the
 *   old lease. Neither loss nor retirement proves that a window closed.
 * - prepare() runs in the exact designated dock click with transient user
 *   activation. The adapter may try one popup synchronously in that click.
 *   observePrepared(ticket) returns the verified child surface with the exact
 *   ticket. This is not a WindowProxy, Origin/URL check, opener, postMessage
 *   claim, or copied token. Both surface slots are private dedicated divs.
 *   The ticket and leases below are local object identities, not wire proof.
 * - verifyGesture(surface, kind, event) accepts only a currently dispatching
 *   native event on the exact verified document/control: the designated
 *   pop-out or return click, focused keyboard/IME input, a dock resize
 *   gesture, or the child window's genuine resize observation. Input bytes
 *   are in the manager's realm.
 *   measure(surface) supplies actual [width, height, cellWidth, cellHeight]
 *   in CSS pixels, independent of terminal output. The original manager
 *   services flushFit(lease) on its bounded layout scheduler; one pending
 *   intent is coalesced, never saved as geometry or inferred from output.
 *
 * One arbiter observes the existing exact worker from revision 0; it must
 * not run alongside a separate dock input or resize dispatcher.
 * send/paste/resize/reportViewport use that worker's contracts.
 * resize gets the current host revision and settles with its next exact
 * acknowledged revision before that revision's projected frame. The previous
 * frame stays visible meanwhile. Keys typed while earlier ones are being
 * delivered, or during a resize, wait and are sent once, in order.
 * There is no replay. Transport bounds decoded snapshot bytes before reportViewport.
 * Leaving or fencing hides/disposes this view, not evidence of worker
 * retirement. The supervisor still owns disconnect/revocation and cleanup.
 */
export function createManagerTerminalHandoff(binding, dock, {
  observeManager, observeSurface, observePrepared, revokeSurface, verifyGesture, measure, send, paste, resize,
  now = () => performance.now(), singleLifetime = false,
} = {}) {
  function surfaceShape(surface) {
    return object(surface) && Object.isFrozen(surface) && surface.binding === binding &&
      surface.origin === binding.origin && object(surface.document) &&
      surface.slot?.localName === "div" && surface.slot.ownerDocument === surface.document;
  }
  const origin = probe(value => new URL(value), binding?.origin);
  if (!object(binding) || !Object.isFrozen(binding) || typeof binding.origin !== "string" ||
      origin?.origin !== binding.origin || !["http:", "https:"].includes(origin.protocol) ||
      !object(binding.attempt) || !surfaceShape(dock) || dock.document !== binding.document ||
      dock.slot.hasChildNodes() || typeof singleLifetime !== "boolean" ||
      [observeManager, observeSurface, observePrepared, revokeSurface, verifyGesture, measure, send, paste, resize, now]
        .some(fn => typeof fn !== "function") ||
      probe(observeManager) !== binding || probe(observeSurface, dock) !== dock ||
      claimedAttempts.has(binding.attempt)) {
    throw new TypeError("An exact, current docked terminal view is required.");
  }
  claimedAttempts.add(binding.attempt);

  const mount = dock.document.createElement("div");
  const viewport = createManagerTerminalViewport(mount);
  mount.addEventListener?.("mousedown", event => { if (!stopped) viewport.press(event); });
  const usedEvents = new WeakSet();
  const pasted = new WeakSet(); // Chunks that must reach the host as a paste.
  let active = null;
  let preparation = null;
  let operation = null;
  let fitIntent = null;
  let stopped = false;
  let checking = false;
  let moving = false;
  let painting = false;
  let sequence = 0;
  let revision = 0;
  let columns = 80;
  let rows = 24;
  let displayed = false;

  function fence() {
    if (stopped) return false;
    stopped = true;
    active = preparation = fitIntent = null;
    displayed = false;
    const pending = operation;
    operation = null;
    viewport.destroy();
    mount.remove();
    pending?.controller.abort();
    return false;
  }

  function parentCurrent() {
    return probe(observeManager) === binding && probe(observeSurface, dock) === dock;
  }

  function switchTo(surface, retiring = null) {
    // Drop the donor lease before any DOM operation. Move only the inert
    // viewport mount, not manager controls, input state or the native iframe.
    if (stopped || moving || painting) return false;
    moving = true;
    active = preparation = fitIntent = null;
    mount.hidden = true;
    try {
      if (retiring !== null) {
        if (probe(revokeSurface, retiring) !== true || stopped ||
            mount.ownerDocument !== retiring.document || retiring.slot.ownerDocument !== retiring.document ||
            mount.parentNode !== retiring.slot) return fence();
        mount.remove();
        if (mount.parentNode !== null || mount.isConnected || retiring.slot.hasChildNodes()) return fence();
      }
      if (!parentCurrent() || probe(observeSurface, surface) !== surface ||
          surface.slot.hasChildNodes()) return fence();
      surface.slot.append(mount); // Adoption, never a cloned display.
      if (stopped || mount.parentNode !== surface.slot || mount.ownerDocument !== surface.document ||
          !parentCurrent() || probe(observeSurface, surface) !== surface ||
          (retiring !== null && retiring.slot.hasChildNodes()) || stopped) return fence();
      active = { surface, lease: token() };
      mount.hidden = false;
      return true;
    } catch {
      return fence();
    } finally {
      moving = false;
    }
  }

  function current() {
    if (stopped || checking || moving || painting) return false;
    checking = true;
    try {
      if (!parentCurrent() || stopped || active === null) return fence();
      const surface = active.surface;
      const observed = probe(observeSurface, surface);
      if (stopped) return false;
      if (surface !== dock && observed !== surface) return switchTo(dock, surface);
      if (observed !== surface || mount.parentNode !== surface.slot ||
          mount.ownerDocument !== surface.document) return fence();
      if (preparation !== null) {
        const time = probe(now);
        if (!Number.isFinite(time)) return fence();
        if (time >= preparation.deadline) preparation = null;
      }
      return !stopped;
    } finally {
      checking = false;
    }
  }

  function owns(lease) {
    return current() && active.lease === lease;
  }

  // Chromium leaves compositionend untrusted; the input adapter admits it only
  // for text the user's own composition showed.
  const genuine = event => event.isTrusted === true || event.type === "compositionend";

  function gesture(lease, kind, event) {
    if (!owns(lease) || !object(event) || !genuine(event) || usedEvents.has(event) ||
        !object(event.currentTarget) || ![1, 2, 3].includes(event.eventPhase) ||
        probe(verifyGesture, active.surface, kind, event) !== true || !owns(lease) ||
        usedEvents.has(event)) return false;
    usedEvents.add(event);
    return true;
  }

  function prepare(lease, event) {
    if (!owns(lease) || active.surface !== dock || preparation !== null ||
        operation !== null || !displayed || event?.type !== "click" || !gesture(lease, "prepare", event) ||
        active.surface !== dock || preparation !== null || operation !== null || !displayed) return null;
    const time = probe(now);
    if (!Number.isFinite(time) || !Number.isFinite(time + prepareMs)) {
      fence();
      return null;
    }
    const ticket = token();
    preparation = { ticket, deadline: time + prepareMs };
    return ticket;
  }

  function blocked(ticket) {
    if (!current() || preparation === null || preparation.ticket !== ticket) return false;
    preparation = null;
    return true; // Nothing moved, so the existing dock lease remains usable.
  }

  function move(ticket) {
    if (!current() || preparation === null || preparation.claimed || preparation.ticket !== ticket) return null;
    const reservation = preparation;
    reservation.claimed = true;
    const child = probe(observePrepared, ticket);
    if (!current() || preparation !== reservation) return null;
    const verified = surfaceShape(child) && child.document !== dock.document &&
      child.ticket === ticket && probe(observeSurface, child) === child;
    if (!current() || preparation !== reservation) return null;
    preparation = null; // Every observed result consumes this preparation.
    if (!verified || !switchTo(child)) return null;
    fitIntent = active.lease; // Initial window fit follows the explicit move.
    return active.lease;
  }

  function returnToDock(lease, event) {
    if (!owns(lease) || active.surface === dock || event?.type !== "click" ||
        !gesture(lease, "return", event)) return null;
    return switchTo(dock) ? active.lease : null;
  }

  async function sendUpdate(pending, args) {
    const options = { signal: pending.controller.signal };
    if (pending.kind === "resize") options.revision = revision;
    try {
      const deliver = pending.kind === "resize" ? resize : pasted.has(args[0]) ? paste : send;
      const accepted = await deliver(...args, Object.freeze(options));
      if (operation !== pending || !current() || operation !== pending) return false;
      if (pending.kind === "resize") {
        if (accepted !== pending.revision) return fence();
        pending.acknowledged = true;
      } else {
        if (accepted !== true) return fence();
        // Waiting keys belong to the surface they were typed on; drop them if it is gone.
        if (pending.queue.length && owns(pending.lease) && operation === pending &&
            preparation === null && displayed) return sendUpdate(pending, [pending.queue.shift()]);
        operation = null;
      }
      return true;
    } catch {
      return operation === pending && fence();
    }
  }

  function enqueue(pending, chunk) {
    const waiting = pending.queue.reduce((total, bytes) => total + bytes.length, 0);
    if (waiting + chunk.length > maxInput) return false;
    const last = pending.queue.at(-1);
    if (last && !pasted.has(last) && !pasted.has(chunk) && printable(last) && printable(chunk)) {
      const joined = new Uint8Array(last.length + chunk.length);
      joined.set(last);
      joined.set(chunk, last.length);
      pending.queue[pending.queue.length - 1] = joined;
    } else pending.queue.push(chunk);
    return true;
  }

  // A resize in flight still shows its previous frame, and typing waits for it.
  const typable = () => displayed || operation?.kind === "resize";

  function sendKeys(lease, chunk, queue) {
    operation = { kind: "input", controller: new AbortController(), lease, queue };
    const pending = operation;
    pending.done = sendUpdate(pending, [chunk]);
    return pending.done;
  }

  function input(lease, event, bytes, refused) {
    if (!owns(lease) || preparation !== null || !typable() || !inputEvent(event) ||
        !gesture(lease, "input", event) || preparation !== null || !typable()) return false;
    const length = ArrayBuffer.isView(bytes) && Object.getPrototypeOf(bytes) === Uint8Array.prototype
      ? byteLengthOf.call(bytes) : 0;
    if (length === 0 || length > maxInput) {
      refused?.("invalid-input");
      return false;
    }
    if (singleLifetime && event.type !== "paste" && Uint8Array.prototype.includes.call(bytes, 0x1d)) {
      refused?.("detach-disabled");
      return false;
    }
    const chunk = new Uint8Array(bytes);
    if (event.type === "paste") pasted.add(chunk);
    viewport.clearSelection(); // As in other terminals, typing ends a selection.
    if (operation !== null) {
      if (operation.lease !== lease || !enqueue(operation, chunk)) {
        refused?.("busy");
        return false;
      }
      return operation.done;
    }
    return sendKeys(lease, chunk, []);
  }

  // The selected text, only for the user's own copy gesture on the terminal.
  function copy(lease, event) {
    return owns(lease) && event?.type === "copy" && gesture(lease, "input", event) ? viewport.selectedText() : "";
  }

  function windowResized(lease, event) {
    if (!owns(lease) || active.surface === dock || event?.type !== "resize" ||
        !gesture(lease, "window-fit", event)) return false;
    fitIntent = lease; // Single bounded marker; never retain an event or size.
    return true;
  }

  function flushFit(lease) {
    if (!owns(lease) || active.surface === dock || fitIntent !== lease || operation !== null || !displayed) {
      return false;
    }
    const size = sizeFor(probe(measure, active.surface));
    if (!owns(lease) || fitIntent !== lease || operation !== null || !displayed) return false;
    fitIntent = null;
    if (size === null || (size[0] === columns && size[1] === rows)) return false;
    return startResize(...size);
  }

  function resizeDock(lease, event, columns, rows) {
    const ready = () => owns(lease) && active.surface === dock && preparation === null &&
      operation === null && displayed;
    if (!ready() || !Number.isInteger(columns) || columns < 1 || columns > maxColumns ||
        !Number.isInteger(rows) || rows < 1 || rows > maxRows ||
        !gesture(lease, "dock-resize", event) || !ready()) return false;
    return startResize(columns, rows);
  }

  function fitDock(lease, nextColumns, nextRows) {
    if (singleLifetime) return false;
    const ready = () => owns(lease) && active.surface === dock && preparation === null &&
      operation === null && displayed;
    if (!ready() || !Number.isInteger(nextColumns) || nextColumns < 1 || nextColumns > maxColumns ||
        !Number.isInteger(nextRows) || nextRows < 1 || nextRows > maxRows) return false;
    if (nextColumns === columns && nextRows === rows) return false;
    return startResize(nextColumns, nextRows);
  }

  function startResize(columns, rows) {
    if (!Number.isSafeInteger(revision + 1)) return fence();
    operation = {
      kind: "resize", controller: new AbortController(), columns, rows,
      revision: revision + 1, acknowledged: false, lease: active.lease, queue: [],
    };
    const pending = operation;
    pending.done = new Promise(resolve => { pending.finish = resolve; });
    displayed = false;
    return sendUpdate(pending, [columns, rows]);
  }

  function reportViewport(nextSequence, nextRevision, frame) {
    if (!current()) return false;
    if (!counter(nextSequence) || nextSequence <= sequence || !counter(nextRevision)) return fence();
    sequence = nextSequence;
    const pending = operation?.kind === "resize" ? operation : null;
    if (pending !== null && !pending.acknowledged && nextRevision === revision) return false;
    if (nextRevision !== (pending?.revision ?? revision) || (pending !== null && !pending.acknowledged)) return fence();
    painting = true;
    let painted = false;
    try { painted = viewport.render(frame, pending?.columns ?? columns, pending?.rows ?? rows); }
    catch { /* No display or frame details reach the caller. */ }
    finally { painting = false; }
    if (!painted || !current()) return fence();
    displayed = true;
    if (pending !== null) {
      revision = pending.revision;
      columns = pending.columns;
      rows = pending.rows;
      operation = null;
      // Keys typed during the resize go out now, if their surface is still here.
      const chunk = pending.lease === active.lease ? pending.queue.shift() : undefined;
      pending.finish(chunk === undefined ? true : sendKeys(pending.lease, chunk, pending.queue));
    }
    return true;
  }

  if (!switchTo(dock)) throw new TypeError("The original terminal view is unavailable.");
  return Object.freeze({
    lease: () => current() ? active.lease : null,
    view: () => current() ? Object.freeze({
      lease: active.lease, docked: active.surface === dock, columns, rows, revision, displayed,
      operation: operation?.kind ?? null, acknowledged: operation?.acknowledged === true,
    }) : null,
    prepare, move, blocked, returnToDock, input, copy, resizeDock, fitDock, windowResized, flushFit, reportViewport,
    destroy: fence,
  });
}

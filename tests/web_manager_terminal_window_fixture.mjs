import { createManagerTerminalPanel } from "./web_manager_terminal_panel.mjs";

// Lab-only observability. The wrapper can neither choose a target nor bypass
// Chromium's popup policy; it calls the real API with the adapter's fixed args.
const actualOpen = window.open;
let observedPopup = null;
let opens = 0;
let openOutcome = null;
window.open = function (url, target, features) {
  if (this !== window || url !== "about:blank" || target !== "_blank" ||
      features !== "popup,width=800,height=480") throw new Error("Unapproved lab popup");
  opens++;
  try {
    observedPopup = Reflect.apply(actualOpen, this, [url, target, features]);
    openOutcome = observedPopup === null ? "null" : "window";
  } catch (error) {
    openOutcome = "exception";
    throw error;
  }
  return observedPopup;
};

const mount = document.querySelector("#panel");
const sibling = document.querySelector("#inert");
const siblingWindow = sibling.contentWindow;
let worker = null;
let detachReceipt = null;
let attaches = 0;
let detaches = 0;
let seq = 0;
let revision = 0;
let pending = null;
const updates = [];
const encoder = new TextEncoder();
const panel = createManagerTerminalPanel(mount, {
  requestAttach(options) {
    attaches++;
    worker = options;
    return new Promise(() => {}); // Separate exact retirement receipt below.
  },
  detach({signal}) {
    if (signal.aborted || detaches) return null;
    detaches++;
    return new Promise(resolve => { detachReceipt = resolve; });
  },
  mountInput(surface, { input, signal }) {
    const control = surface.ownerDocument.createElement("div");
    control.textContent = "Terminal input";
    control.tabIndex = 0;
    if (surface.ownerDocument === document) control.id = "input";
    surface.append(control);
    for (const type of ["keydown", "beforeinput"]) {
      control.addEventListener(type, event => {
        const text = event.type === "keydown" ? event.key : event.data;
        if (/^[a-z]$/.test(text) && input(event, encoder.encode(text))) event.preventDefault();
      }, { signal });
    }
    return () => control.remove();
  },
  send(bytes, { signal }) {
    if (signal.aborted || updates.length >= 16) return false;
    updates.push({kind: "input", text: String.fromCharCode(...bytes)});
    return true;
  },
  paste(bytes, { signal }) {
    if (signal.aborted || updates.length >= 16) return false;
    updates.push({kind: "paste", text: new TextDecoder().decode(bytes)});
    return true;
  },
  resize(columns, rows, { signal, revision: previous }) {
    if (signal.aborted || pending !== null || previous !== revision || updates.length >= 16) return false;
    revision++;
    pending = { columns, rows, signal };
    updates.push({kind: "resize", columns, rows, revision});
    return revision; // The fixture releases the new projection in a later task.
  },
});
panel.show("terminals");
const dockSlot = mount.querySelector(".workspace-manager-terminal-dock > div");
dockSlot.id = "dock";
mount.querySelector(".workspace-manager-terminal-popout").id = "open";
mount.querySelector(".workspace-manager-toolbar > button").id = "attach";
mount.querySelector(".workspace-manager-toolbar > button:nth-child(2)").id = "detach";

function frame(columns, rows) {
  return {
    columns, rows, cursor: {column: 0, row: 0, visible: false},
    cells: Array.from({length: rows}, (_, row) => Array.from({length: columns},
      (_, column) => row === 0 && column === 0 ? "<literal>" : " ")),
  };
}
let viewport = null;
let originalSlot = null, originalInput = null;

window.fixture = {
  admit: () => {
    if (worker === null || viewport !== null) return false;
    worker.reportStatus({state: "local-client", reason: null, local_cleanup_confirmed: null});
    viewport = dockSlot.firstElementChild;
    return viewport !== null && worker.reportViewport(++seq, 0, frame(80, 24));
  },
  state: () => {
    const notice = mount.querySelector(".workspace-manager-terminal-window-status").textContent;
    if (notice.startsWith("The same terminal is in a separate window")) return "window";
    if (notice.startsWith("The old terminal surface is retired")) return "dock-surface-retired";
    if (notice.startsWith("The browser blocked")) return "blocked";
    return worker?.signal.aborted ? "window-unverified" : "dock";
  },
  pinSurface: () => {
    const child = observedPopup?.document;
    if (viewport.ownerDocument !== child || originalSlot !== null) return false;
    originalSlot = viewport.parentNode;
    originalInput = child.querySelector('[tabindex="0"]');
    return originalSlot !== null && originalInput !== null;
  },
  originalInput: () => originalInput,
  facts: () => ({
    opens, openOutcome,
    attaches, detaches,
    workerAborted: worker?.signal.aborted ?? null,
    closed: observedPopup?.closed ?? null,
    dock: viewport !== null && dockSlot.firstElementChild === viewport,
    originalEmpty: originalSlot !== null && !originalSlot.hasChildNodes(),
    child: (() => {
      try { return viewport.isConnected && viewport.ownerDocument === observedPopup.document; }
      catch { return false; }
    })(),
    cleared: viewport !== null && !viewport.isConnected && viewport.textContent === "",
    sibling: sibling === document.querySelector("#inert") && sibling.contentWindow === siblingWindow,
    draft: document.querySelector("#draft").value,
    pending: pending !== null,
    pendingAborted: pending?.signal.aborted ?? null,
    updates,
  }),
  project: () => {
    if (pending === null || pending.signal.aborted) return false;
    const {columns, rows} = pending;
    pending = null;
    return worker.reportViewport(++seq, revision, frame(columns, rows));
  },
  loseManager: () => { dockSlot.parentNode.remove(); },
  settleDetach: cleanup => {
    detachReceipt({state: "retired", reason: "detached", local_cleanup_confirmed: cleanup});
  },
  notices: () => [...mount.querySelectorAll('[role="status"]')].map(node => node.textContent),
};

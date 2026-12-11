const copyLimit = 64 * 1024;
const snapshotLifetime = 30_000;

// Only the approved renderer supplies rows, using the exact same projection
// as its table. No clipboard access, read request, or timer is needed to mount.
export function mountLogsCopy(window, toolbar, panel, visible, approved) {
  const document = toolbar.ownerDocument;
  const control = document.createElement("button");
  control.type = "button";
  control.className = "workspace-action";
  control.textContent = "Copy visible logs";
  control.disabled = true;
  const status = document.createElement("p");
  status.setAttribute("role", "status");
  toolbar.append(control, status);

  let connection = {}, view = null, until = 0, writing = false;
  function shown(selection) {
    return selection !== null && selection === view && selection.logs === panel.logs &&
      selection.logs.source === panel.source.value && selection.logs.level === panel.level.value &&
      selection.filter === panel.filter.value && panel.result.contains(selection.table) &&
      !selection.table.closest?.("[hidden], [inert]") &&
      selection.table.checkVisibility?.({ opacityProperty: true, visibilityProperty: true }) !== false &&
      visible();
  }
  const fresh = () => window.performance.now() < until && approved();

  control.addEventListener("click", async event => {
    const selection = view;
    if (event.isTrusted !== true || control.disabled || writing || !shown(selection)) return;
    if (!fresh()) {
      status.textContent = "The displayed logs are no longer verified for copying. Refresh logs first.";
      return;
    }
    const text = selection.rows.map(row => row.join("\t")).join("\n");
    if (new TextEncoder().encode(text).length > copyLimit) {
      status.textContent = "Visible logs exceed the clipboard limit. Narrow the filter and try again.";
      return;
    }
    const witness = connection;
    writing = true;
    control.disabled = true;
    status.textContent = "";
    let result = "Clipboard write was not confirmed.";
    try {
      const clipboard = window.isSecureContext === true ? window.navigator?.clipboard : null;
      if (typeof clipboard?.writeText !== "function") {
        result = "Clipboard writing is unavailable in this browser.";
      } else {
        // Start the write within the trusted gesture; do not prompt or
        // fetch elsewhere. A write already handed to the browser cannot
        // be cancelled if the original selection changes.
        await clipboard.writeText(text);
        result = "Visible logs copied.";
      }
    } catch {
      // Do not surface exceptions or clipboard contents.
    } finally {
      writing = false;
      control.disabled = view === null;
      if (witness === connection && shown(selection) && fresh()) status.textContent = result;
    }
  });

  const loopbackOffline = window.navigator?.onLine === false;
  const online = () => loopbackOffline || window.navigator?.onLine !== false;
  return {
    clear() {
      view = null;
      until = 0;
      control.disabled = true;
      status.textContent = "";
    },
    disconnect() {
      connection = {};
      until = 0;
      status.textContent = "";
    },
    capture() { return !online() ? null : connection; },
    verified(witness) {
      if (witness === connection && online()) {
        until = window.performance.now() + snapshotLifetime;
      }
    },
    show(table, rows) {
      view = table ? { table, rows, logs: panel.logs, filter: panel.filter.value } : null;
      control.disabled = writing || view === null;
      status.textContent = "";
    },
  };
}

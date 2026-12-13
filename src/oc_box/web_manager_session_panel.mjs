// Fixed manager asset: /oc-box/studio/web_manager_session_panel.mjs.
// Integrate on the manager origin only, as a bounded no-store JS module.
// The original private bootstrap calls mountApprovedManagerWorkspaceReads
// with its enrollmentKey, slot, and foreground-approved capabilities.
// Only an armed original Sessions snapshot may offer a review.
import { mountWorkspaceProposals } from "./web_manager_operation_panels.mjs";

const limit = 16;
const totalLimit = 1000;
const searchLimit = 128;
const favoriteLimit = 64;
const favoriteLifetime = 600_000;
const titleBytes = 160;
const sessionID = /^ses[A-Za-z0-9_-]{1,125}$/u;
const unsafeTitle = /[\\/\p{C}\p{Z}]/u;
const encoder = new TextEncoder();
const word32 = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/u;
const archiveDomain = "oc-box/studio-manager/session-archive-";
const treeDomain = "oc-box/studio-manager/session-tree-";
const messages = new Map([
  ["p", "No final result yet. Check the original foreground review."],
  ["s", "The requested archive state was verified. Refresh to see the new catalog."],
  ["n", "No session archive write was admitted. Refresh for a new selection."],
  ["u", "The session archive change could not be verified. Do not retry; check on the host."],
]);
const unknown = "No verified result is available. Do not resend this proposal; check on the host.";
const treeMessages = new Map([
  ["s", "The read-only tree was shown on the host. No change was made."],
  ["n", "No verified tree was returned. Refresh to request a new inspection."],
]);
const unavailable = () => new TypeError("The session review exchange was not verified.");

export function prepareSessionArchive(window, readKey, currentDocument) {
  return prepareReview(window, readKey, currentDocument, false);
}

export function prepareSessionTreeInspection(window, readKey, currentDocument) {
  return prepareReview(window, readKey, currentDocument, true);
}

export function prepareSessionBackup(window, readKey, currentDocument, actionsMount) {
  const archiveOrigin = actionsMount?.dataset?.archiveResult;
  const liveOperations = actionsMount?.dataset?.liveOperations === "true";
  if (!archiveOrigin && !liveOperations) return null;
  let active = null;
  let closed = false;
  function discard(view) {
    if (active === view) active = null;
    view.panels?.destroy();
    view.mount.remove();
  }
  return Object.freeze({
    async open(catalog, index, visible) {
      if (active !== null) return null;
      if (closed || !currentDocument() || readKey() === null || !visible()) throw unavailable();
      const mount = actionsMount.ownerDocument.createElement("div");
      mount.id = "studio-session-backup-result";
      const view = active = {mount, panels: null};
      const currentSelection = () => active === view && readKey() !== null &&
        currentDocument() && visible();
      const originalDocument = () => currentDocument() && mount.isConnected &&
        mount.parentNode === actionsMount.parentNode;
      try {
        const panels = view.panels = await mountWorkspaceProposals(
          mount, window, readKey(), currentSelection, originalDocument,
          Object.freeze({catalog, index, archiveOrigin, liveOperations}),
        );
        if (!currentSelection()) throw unavailable();
        // The result belongs to this document, outside the replaceable read view.
        actionsMount.after(mount);
        return Object.freeze({
          show: panels.show,
          retireSelection() {
            if (active === view && !panels.retireSelection()) discard(view);
          },
        });
      } catch {
        discard(view);
        throw unavailable();
      }
    },
    destroy() {
      closed = true;
      if (active !== null) discard(active);
    },
  });
}

async function prepareReview(window, readKey, currentDocument, tree) {
  const { subtle } = window.crypto;
  const fetch = window.fetch.bind(window);
  const origin = window.location.origin;
  const domain = tree ? treeDomain : archiveDomain;
  const input = (stage, ...parts) => {
    const header = encoder.encode(`${domain}${stage}/v1\0`);
    const out = new Uint8Array(header.length + parts.reduce((size, data) => size + data.length, 0));
    out.set(header);
    let offset = header.length;
    for (const data of parts) { out.set(data, offset); offset += data.length; }
    return out;
  };
  const decode = word => {
    if (word32.exec(word)?.[0] !== word) throw unavailable();
    return Uint8Array.from(window.atob(word.replaceAll("-", "+").replaceAll("_", "/") + "="),
      value => value.charCodeAt(0));
  };
  const encode = bytes => window.btoa(String.fromCharCode(...bytes)).replaceAll("+", "-")
    .replaceAll("/", "_").replace(/=$/u, "");
  const derived = new Uint8Array(await subtle.sign("HMAC", readKey, input("key")));
  let key;
  try {
    if (!currentDocument()) throw unavailable();
    key = await subtle.importKey("raw", derived, {name: "HMAC", hash: "SHA-256"}, false, ["sign", "verify"]);
  } finally { derived.fill(0); }

  return async (token, choice, visible, signal) => {
    const proposal = choice !== null;
    const stage = tree ? "inspect" : proposal ? "propose" : "status";
    const controller = new AbortController();
    const timeout = tree ? 36000 : 5000;
    const deadline = window.performance.now() + timeout;
    const abort = () => controller.abort();
    const timer = window.setTimeout(abort, timeout);
    signal?.addEventListener("abort", abort, { once: true });
    const check = () => {
      if (!currentDocument() || !visible() || signal?.aborted || controller.signal.aborted ||
          window.performance.now() >= deadline) throw unavailable();
    };
    try {
      check();
      const catalog = decode(token);
      const word = new Uint8Array(32);
      if (tree) {
        if (!Number.isInteger(choice?.index) || choice.index < 0 || choice.index >= limit) {
          throw unavailable();
        }
        word[0] = 105; // Only the read-only Inspect opcode.
        word[1] = choice.index;
      } else if (proposal) {
        word[0] = choice.deleteTree ? 100 : choice.archived ? 117 : 97;
        word[1] = choice.index;
      } else window.crypto.getRandomValues(word);
      const proof = new Uint8Array(await subtle.sign("HMAC", key, input(stage, catalog, word)));
      check();
      const url = `${origin}/oc-box/studio/${tree ? "session-tree" : "session-archive"}/${stage}`;
      const response = await fetch(url, {
        method: "POST", mode: "same-origin", credentials: "omit", redirect: "error", cache: "no-store",
        referrerPolicy: "origin", signal: controller.signal,
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: `catalog=${token}&word=${encode(word)}&proof=${encode(proof)}`,
      });
      check();
      const h = response.headers;
      if (response.type !== "basic" || response.redirected || response.url !== url ||
          h.get("cache-control") !== "no-store" || h.has("content-encoding")) throw unavailable();
      if (proposal && !tree) {
        if (response.status !== 204 || response.body || h.has("content-type") ||
            h.has("content-length")) throw unavailable();
        return null;
      }
      if (response.status !== 200 || h.get("content-type") !== "text/plain" ||
          h.get("content-length") !== "44" || h.get("x-content-type-options") !== "nosniff" ||
          !response.body) throw unavailable();
      const reader = response.body.getReader();
      const bytes = new Uint8Array(44);
      let offset = 0, ended = false;
      try {
        for (;;) {
          const { value, done } = await reader.read();
          check();
          if (done) { ended = true; break; }
          if (!value.byteLength || value.byteLength > 44 - offset) throw unavailable();
          bytes.set(value, offset);
          offset += value.byteLength;
        }
      } finally {
        if (!ended) void reader.cancel().catch(() => {});
        reader.releaseLock();
      }
      if (offset !== 44) throw unavailable();
      const code = String.fromCharCode(bytes[0]);
      if (!(tree ? treeMessages : messages).has(code) || await subtle.verify("HMAC", key,
        decode(String.fromCharCode(...bytes.subarray(1))), input("result", bytes.subarray(0, 1), catalog, word)
      ) !== true) throw unavailable();
      check();
      return code;
    } finally {
      window.clearTimeout(timer);
      signal?.removeEventListener("abort", abort);
    }
  };
}

function own(record, key) {
  const field = Object.getOwnPropertyDescriptor(record, key);
  if (!field?.enumerable || !Object.hasOwn(field, "value")) throw new TypeError();
  return field.value;
}

function fields(record, ...keys) {
  if (!record || Object.getPrototypeOf(record) !== Object.prototype ||
      Reflect.ownKeys(record).length !== keys.length) throw new TypeError();
  return keys.map(key => own(record, key));
}

export function checkedSessions(raw) {
  const paged = raw && Object.hasOwn(raw, "page");
  const offered = raw && Object.hasOwn(raw, "archiveReview");
  const inspect = raw && Object.hasOwn(raw, "treeReview");
  const deletable = raw && Object.hasOwn(raw, "deleteReview");
  const backup = raw && Object.hasOwn(raw, "sessionBackupReview");
  const [entries, position, ...rest] = fields(raw, "sessions",
    ...(paged ? ["page", "total", "view"] : ["hasEarlier"]),
    ...(offered ? ["archiveReview"] : []), ...(inspect ? ["treeReview"] : []),
    ...(deletable ? ["deleteReview"] : []),
    ...(backup ? ["sessionBackupReview"] : []));
  const [total, view] = paged ? rest : [];
  const hasEarlier = !paged && position;
  const review = offered ? rest[paged ? 2 : 0] : undefined;
  const treeReview = inspect ? own(raw, "treeReview") : undefined;
  const deleteReview = deletable ? own(raw, "deleteReview") : undefined;
  const sessionBackupReview = backup ? own(raw, "sessionBackupReview") : undefined;
  const word = value => typeof value === "string" && word32.exec(value)?.[0] === value;
  if (offered && (!word(review) || (paged && review !== view))) throw unavailable();
  if (inspect && (!paged || !word(treeReview) || treeReview !== view)) throw unavailable();
  if (deletable && (!paged || !word(deleteReview) || deleteReview !== view)) throw unavailable();
  if (backup && (!paged || !word(sessionBackupReview) || sessionBackupReview !== view)) throw unavailable();
  if (!Array.isArray(entries) || Object.getPrototypeOf(entries) !== Array.prototype ||
      entries.length > limit || Reflect.ownKeys(entries).length !== entries.length + 1) throw new TypeError();
  if (paged) {
    if (!word(view) || !Number.isSafeInteger(total) || total < 0 || total > totalLimit ||
        !Number.isSafeInteger(position) || position < 0 || position * limit >= Math.max(1, total) ||
        entries.length !== Math.min(limit, total - position * limit) ||
        ((offered || inspect || deletable || backup) && entries.length === 0)) throw new TypeError();
  } else if (typeof hasEarlier !== "boolean" || (entries.length === limit && !hasEarlier)) {
    throw new TypeError();
  }
  const seen = new Set();
  const rows = Array.from({ length: entries.length }, (_, index) => {
    const [id, title, child, archived, parent] = fields(own(entries, String(index)),
      "id", "title", "child", "archived", ...(paged ? ["parent"] : []));
    if (typeof id !== "string" || sessionID.exec(id)?.[0] !== id || seen.has(id) ||
        typeof title !== "string" || !title || title !== title.trim() || title.length > titleBytes ||
        unsafeTitle.test(title.replaceAll(" ", "")) || encoder.encode(title).length > titleBytes ||
        typeof child !== "boolean" || typeof archived !== "boolean" ||
        (paged && parent !== null && (!child || typeof parent !== "string" ||
          sessionID.exec(parent)?.[0] !== parent || parent === id))) throw new TypeError();
    seen.add(id);
    return [title, id, child ? "Child" : "Root", archived ? "Archived" : "Not archived",
      ...(paged ? [parent ?? (child ? "Not in this snapshot" : "—")] : [])];
  });
  const page = paged ? { position, total, view } : null;
  return { rows, page, hasEarlier, ...(offered ? { archiveReview: review } : {}),
    ...(inspect ? { treeReview } : {}), ...(deletable ? { deleteReview } : {}),
    ...(backup ? { sessionBackupReview } : {}) };
}

// One paired reader owns these display IDs. Its local lifetime starts before
// host approval; it neither observes nor extends the host's read grant.
export function createSessionFavorites(window, currentDocument) {
  const ids = new Set();
  const deadline = window.performance.now() + favoriteLifetime;
  const loopbackOffline = window.navigator?.onLine === false;
  const online = () => loopbackOffline || window.navigator?.onLine !== false;
  let closed = false, onClose = null, timer = null;

  function close() {
    if (closed) return;
    closed = true;
    ids.clear();
    window.clearTimeout(timer);
    window.removeEventListener("offline", close);
    const renderClosed = onClose;
    onClose = null;
    renderClosed?.();
  }

  function available() {
    if (!closed && (window.performance.now() >= deadline ||
        !online() || !currentDocument())) close();
    return !closed;
  }

  return Object.freeze({
    available,
    has: id => ids.has(id),
    full: () => ids.size >= favoriteLimit,
    toggle(id) {
      if (available() && !ids.delete(id) && ids.size < favoriteLimit) ids.add(id);
    },
    clear() { ids.clear(); },
    show(renderClosed) {
      if (!available()) return;
      onClose = renderClosed;
      if (timer === null) {
        timer = window.setTimeout(close, Math.max(0, deadline - window.performance.now()));
        window.addEventListener("offline", close);
      }
    },
    hide() { onClose = null; },
    close,
  });
}

export function renderSessions(document, raw, {
  actions, inspectTree, openBackup, openSession, visible, treeVisible, onTreeCancel, onBackupCancel, navigate, favorites, favoritesVisible,
} = {}) {
  const { rows, page, hasEarlier, archiveReview, treeReview, deleteReview, sessionBackupReview } = checkedSessions(raw);
  const panel = document.createElement("section");
  const offersArchive = Boolean(archiveReview && actions && visible);
  const offersDelete = Boolean(deleteReview && actions && visible);
  const offersTree = Boolean(treeReview && inspectTree && treeVisible && onTreeCancel);
  const offersBackup = Boolean(sessionBackupReview && openBackup && visible && onBackupCancel);
  const offersOpen = typeof openSession === "function";
  const offersReview = offersArchive || offersDelete || offersTree || offersBackup || offersOpen;
  const offersFavorites = Boolean(page && favoritesVisible && favorites?.available());
  const actionNotice = document.createElement("p");
  actionNotice.setAttribute("role", "status");
  const status = document.createElement("button");
  status.type = "button";
  status.textContent = "Check archive status";
  status.hidden = true;
  const buttons = [];
  const displayed = [];
  const favoriteButtons = [];
  let spent = false, pending = false, inspection = null;
  let backupView = null;
  const cancelBackup = () => {
    backupView?.panels?.retireSelection();
    backupView = null;
  };
  const cancelTree = () => {
    if (!inspection) return;
    inspection.controller.abort();
    actionNotice.textContent = "Tree inspection cancelled in this view. Refresh sessions to start again.";
  };
  if (offersTree) onTreeCancel(cancelTree);
  if (offersBackup) onBackupCancel(cancelBackup);

  async function act(event, choice, row = null) {
    const shown = () => visible(panel) && (row === null || !row.hidden);
    if (!event.isTrusted || !shown() || pending ||
        (choice !== null ? spent : status.hidden)) return;
    pending = status.disabled = true;
    if (choice !== null) {
      spent = true;
      for (const button of buttons) button.disabled = true;
      actionNotice.textContent = "Requesting original foreground review…";
    }
    try {
      const code = await actions(archiveReview, choice, shown);
      if (!visible(panel)) return;
      actionNotice.textContent = code === null
        ? "Proposal acknowledged. This does not confirm a change. Review the exact action on the host."
        : messages.get(code);
      if (code !== null && code !== "p") status.hidden = true;
    } catch {
      if (visible(panel)) actionNotice.textContent = unknown;
    } finally {
      pending = status.disabled = false;
      if (choice !== null && visible(panel)) status.hidden = false;
    }
  }

  async function inspect(event, index, row) {
    const shown = () => treeVisible(panel) && !row.hidden;
    if (event.isTrusted !== true || spent || pending || !shown()) return;
    const controller = new AbortController();
    inspection = { controller, row };
    spent = pending = true;
    for (const control of buttons) control.disabled = true;
    actionNotice.textContent = "Approve the read-only tree inspection on the host. Keep this page open.";
    try {
      const code = await inspectTree(treeReview, { index }, shown, controller.signal);
      if (shown() && !controller.signal.aborted) actionNotice.textContent = treeMessages.get(code);
    } catch {
      if (shown() && !controller.signal.aborted) {
        actionNotice.textContent = "No verified tree result is available. Check the original host review.";
      }
    } finally {
      inspection = null;
      pending = false;
    }
  }
  async function selectBackup(event, index, row, id) {
    const shown = () => visible(panel) && !row.hidden;
    if (event.isTrusted !== true || spent || pending || !shown()) return;
    spent = pending = true;
    for (const control of buttons) control.disabled = true;
    const view = backupView = {panels: null};
    actionNotice.textContent = `Selected for backup: ${id}.`;
    try {
      const current = () => backupView === view && shown();
      const panels = await openBackup(sessionBackupReview, index, current);
      if (!current()) {
        panels?.retireSelection();
        return;
      }
      if (panels === null) {
        actionNotice.textContent = "This tab already has a session backup request.";
        return;
      }
      view.panels = panels;
      panels.show("backups");
    } catch {
      if (shown()) actionNotice.textContent = "The original-tab session backup result connection is unavailable.";
    } finally {
      pending = false;
    }
  }
  if (rows.length) {
    const scroll = document.createElement("div");
    scroll.className = "workspace-manager-table-scroll";
    const table = document.createElement("table");
    table.className = "workspace-manager-table";
    table.setAttribute("aria-label", page ? "Workspace sessions" : "Recent workspace sessions");
    const head = document.createElement("thead");
    const header = document.createElement("tr");
    for (const label of ["Title", "Session ID", "Type", "Archive status",
      ...(page ? ["Parent in workspace"] : []), ...(offersReview ? ["Review"] : []),
      ...(offersFavorites ? ["Favorites"] : [])]) {
      const cell = document.createElement("th");
      cell.scope = "col";
      cell.textContent = label;
      header.append(cell);
    }
    head.append(header);
    const body = document.createElement("tbody");
    for (const [index, values] of rows.entries()) {
      const row = document.createElement("tr");
      for (const value of values) {
        const cell = document.createElement("td");
        cell.textContent = value;
        row.append(cell);
      }
      if (offersFavorites) {
        const cell = document.createElement("td");
        const control = document.createElement("button");
        control.type = "button";
        control.setAttribute("aria-label", `Favorite: ${values[0]} (${values[1]})`);
        favoriteButtons.push(control);
        cell.append(control);
        row.append(cell);
      }
      if (offersReview) {
        const cell = document.createElement("td");
        const action = (label, handler) => {
          const button = document.createElement("button");
          button.type = "button";
          button.textContent = label;
          button.setAttribute("aria-label", `${label} ${values[1]}`);
          button.addEventListener("click", handler);
          buttons.push(button);
          cell.append(button);
        };
        if (offersOpen && values[3] !== "Archived") {
          action("Open in Chat", event => {
            if (event.isTrusted) openSession(values[1]);
          });
        }
        if (offersArchive) {
          const archived = values[3] === "Archived";
          action(archived ? "Review unarchive" : "Review archive",
            event => { void act(event, { index, archived }, row); });
        }
        if (offersDelete) action("Review delete", event => { void act(event, { index, deleteTree: true }, row); });
        if (offersTree) action("Inspect tree", event => { void inspect(event, index, row); });
        if (offersBackup) action("Select for backup", event => { void selectBackup(event, index, row, values[1]); });
        row.append(cell);
      }
      body.append(row);
      displayed.push(row);
    }
    table.append(head, body);
    scroll.append(table);
    panel.append(scroll);
  }
  const notice = document.createElement("p");
  notice.textContent = page ? (page.total === 0 ? "No sessions in this verified workspace snapshot." :
    `Showing ${page.position * limit + 1}–${page.position * limit + rows.length} of ${page.total} sessions in this snapshot. Refresh to see changes.`) : rows.length ?
    `${rows.length} recent workspace session${rows.length === 1 ? "" : "s"} shown.` :
    hasEarlier ? "No sessions in this snapshot." : "No sessions in this workspace.";
  if (hasEarlier) notice.textContent += " Earlier sessions may not be shown.";
  panel.append(notice);
  if (page) {
    for (const [direction, caption, enabled] of [
      ["newer", "Newer sessions", page.position > 0],
      ["older", "Older sessions", (page.position + 1) * limit < page.total],
    ]) {
      const step = document.createElement("button");
      step.type = "button";
      step.textContent = caption;
      step.disabled = !enabled || !navigate;
      step.addEventListener("click", event => {
        if (event.isTrusted && !step.disabled && (!pending || inspection) && visible?.(panel)) navigate({
          direction, view: page.view, position: page.position, total: page.total,
        });
      });
      panel.append(step);
    }
    if (displayed.length) {
      const label = document.createElement("label");
      label.textContent = "Filter this page by title or ID";
      const filter = document.createElement("input");
      filter.type = "search";
      filter.maxLength = searchLimit;
      filter.autocomplete = "off";
      filter.spellcheck = false;
      const archiveLabel = document.createElement("label");
      archiveLabel.textContent = "Archive status on this page";
      const scope = document.createElement("select");
      for (const [value, caption] of [["all", "All"], ["archived", "Archived"], ["current", "Not archived"]]) {
        const option = document.createElement("option");
        option.value = value;
        option.textContent = caption;
        scope.append(option);
      }
      scope.value = "all";
      const onlyFavorites = offersFavorites ? document.createElement("input") : null;
      const matches = document.createElement("p");
      matches.setAttribute("role", "status");
      const update = () => {
        const markedOnly = onlyFavorites?.checked && favorites.available();
        const term = filter.value.slice(0, searchLimit).toLowerCase();
        let count = 0;
        rows.forEach(([title, id, , archived], index) => {
          const matching = (!markedOnly || favorites.has(id)) &&
            (scope.value === "all" ||
            (scope.value === "archived" && archived === "Archived") ||
            (scope.value === "current" && archived === "Not archived")) &&
            (title.toLowerCase().includes(term) || id.toLowerCase().includes(term));
          displayed[index].hidden = !matching;
          if (matching) count++;
        });
        if (inspection?.row.hidden) cancelTree();
        matches.textContent = `${count} of ${rows.length} sessions match on this page.`;
      };
      filter.addEventListener("input", update);
      scope.addEventListener("change", update);
      label.append(filter);
      archiveLabel.append(scope);
      panel.append(label, archiveLabel);
      if (onlyFavorites) {
        onlyFavorites.type = "checkbox";
        const favoritesLabel = document.createElement("label");
        favoritesLabel.textContent = "Favorites only on this page";
        favoritesLabel.append(onlyFavorites);
        const clear = document.createElement("button");
        clear.type = "button";
        clear.textContent = "Clear document favorites";
        const favoriteNotice = document.createElement("p");
        favoriteNotice.setAttribute("role", "status");
        const eligible = event => event.isTrusted && favoritesVisible(panel) && favorites.available();

        function paint(available) {
          onlyFavorites.disabled = clear.disabled = !available;
          if (!available) onlyFavorites.checked = false;
          const full = available && favorites.full();
          for (const [index, control] of favoriteButtons.entries()) {
            const marked = available && favorites.has(rows[index][1]);
            control.textContent = marked ? "Favorited" : "Favorite";
            control.setAttribute("aria-pressed", String(marked));
            control.disabled = !available || (full && !marked);
          }
          favoriteNotice.textContent = !available ? "Favorites are unavailable for this Studio document." :
            full ? "Document favorite limit reached. Remove a favorite or clear favorites to add more." :
              "Favorites stay in this Studio document. Only verified rows on this page are shown.";
          update();
        }

        favoriteButtons.forEach((control, index) => {
          control.addEventListener("click", event => {
            if (control.disabled || displayed[index].hidden || !eligible(event)) return;
            favorites.toggle(rows[index][1]);
            paint(favorites.available());
            if (displayed[index].hidden) onlyFavorites.focus();
          });
        });
        onlyFavorites.addEventListener("change", event => {
          if (eligible(event)) update();
        });
        clear.addEventListener("click", event => {
          if (!eligible(event) || clear.disabled) return;
          favorites.clear();
          paint(true);
        });
        panel.append(favoritesLabel, clear, favoriteNotice);
        favorites.show(() => paint(false));
        paint(favorites.available());
      }
      panel.append(matches);
    }
  }
  if (offersArchive) {
    status.addEventListener("click", event => { void act(event, null); });
    panel.append(status);
  }
  if (offersReview) panel.append(actionNotice);
  return panel;
}

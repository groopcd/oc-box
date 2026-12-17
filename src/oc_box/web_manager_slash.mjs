// Live Web Studio slash-command autocomplete, built-in actions, pickers, and output cards.
// Pure DOM (zero innerHTML), strictly scoped to live full-mode attached/owned Studio.

export const BUILTIN_COMMANDS = Object.freeze([
  { name: "new", aliases: ["clear"], takesArgs: false, badge: "Built-in", desc: "Start a new chat draft" },
  { name: "compact", aliases: ["summarize"], takesArgs: false, badge: "Built-in", desc: "Compact session context" },
  { name: "undo", aliases: [], takesArgs: false, badge: "Built-in", desc: "Revert the last turn (stage undo)" },
  { name: "redo", aliases: [], takesArgs: false, badge: "Built-in", desc: "Restore the last reverted turn" },
  { name: "fork", aliases: [], takesArgs: false, badge: "Built-in", desc: "Fork this conversation into a new session" },
  { name: "rename", aliases: [], takesArgs: true, argHint: "<title>", badge: "Built-in", desc: "Rename the current session" },
  { name: "abort", aliases: ["stop", "interrupt"], takesArgs: false, badge: "Built-in", desc: "Interrupt the active OpenCode run" },
  { name: "model", aliases: ["models"], takesArgs: false, picker: true, argHint: "[provider/model]", badge: "Built-in", desc: "Switch or browse available models" },
  { name: "agent", aliases: ["agents"], takesArgs: false, picker: true, argHint: "[name]", badge: "Built-in", desc: "Switch or browse available agents" },
  { name: "skill", aliases: ["skills"], takesArgs: false, picker: true, argHint: "[id]", badge: "Built-in", desc: "Load or browse OpenCode skills" },
  { name: "mcps", aliases: ["mcp"], takesArgs: false, badge: "Built-in", desc: "Show connected MCP servers" },
  { name: "diff", aliases: [], takesArgs: false, badge: "Built-in", desc: "Show modified files and diffs in this session" },
  { name: "btw", aliases: [], takesArgs: true, argHint: "<question>", badge: "Built-in", desc: "Ask a side question without modifying history" },
  { name: "export", aliases: [], takesArgs: false, badge: "Built-in", desc: "Download sanitized session JSON" },
  { name: "reload", aliases: [], takesArgs: false, badge: "Built-in", desc: "Reload OpenCode config, commands, skills, and MCPs" },
  { name: "status", aliases: [], takesArgs: false, badge: "Studio", desc: "Open Workspace Inspector → Status" },
  { name: "sessions", aliases: [], takesArgs: false, badge: "Studio", desc: "Focus left Sessions search" },
  { name: "settings", aliases: [], takesArgs: false, badge: "Studio", desc: "Open Workspace Inspector → Settings" },
  { name: "help", aliases: [], takesArgs: false, badge: "Studio", desc: "Show all available slash commands" },
]);

const _BUILTIN_LOOKUP = new Map();
for (const cmd of BUILTIN_COMMANDS) {
  _BUILTIN_LOOKUP.set(cmd.name, cmd);
  for (const alias of cmd.aliases) _BUILTIN_LOOKUP.set(alias, cmd);
}

function _el(document, tag, className = "", text = "") {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text) node.textContent = text;
  return node;
}

function _fuzzyMatch(haystack, needle) {
  let hi = 0;
  for (let ni = 0; ni < needle.length; ni++) {
    const idx = haystack.indexOf(needle[ni], hi);
    if (idx < 0) return false;
    hi = idx + 1;
  }
  return true;
}

export function rankSlashCommands(items, rawQuery) {
  const q = String(rawQuery || "").trim().toLowerCase();
  if (!q) {
    return [...items].sort((a, b) => a.name.localeCompare(b.name));
  }
  const scored = [];
  for (const item of items) {
    const name = item.name.toLowerCase();
    const desc = (item.desc || "").toLowerCase();
    const aliases = (item.aliases || []).map(a => a.toLowerCase());
    let score = 0;
    if (name === q) score = 1000;
    else if (name.startsWith(q)) score = 700;
    else if (aliases.some(a => a === q)) score = 650;
    else if (aliases.some(a => a.startsWith(q))) score = 550;
    else if (name.includes(q)) score = 380;
    else if (_fuzzyMatch(name, q)) score = 250;
    else if (desc.includes(q)) score = 140;
    if (score > 0) scored.push({ item, score });
  }
  scored.sort((a, b) => b.score - a.score || a.item.name.localeCompare(b.item.name));
  return scored.map(x => x.item);
}

export function parseSlashInput(rawText) {
  if (typeof rawText !== "string") return null;
  const trimmed = rawText.trim();
  if (!trimmed.startsWith("/")) return null;
  const m = /^\/([A-Za-z0-9_.:/@-]{1,128})(?:\s+([\s\S]*))?$/u.exec(trimmed);
  if (!m) return null;
  return { name: m[1], args: (m[2] || "").trim() };
}

export function mountLiveSlashCommands({
  document,
  composerMount,
  composer,
  alive,
  runLive,
  action,
  renderMarkdown,
  isDraft,
  getSessionId,
  openNewChatDraft,
  promoteDraftSession,
  switchSession,
  reloadTranscript,
  refreshRail,
  refreshSidebar,
  renameSessionLocal,
  setDraftModel,
  setDraftAgent,
  getDraftPrefs = null,
  openInspectorTab,
  focusRailSearch,
  markChatActive,
}) {
  let catalog = { commands: [], skills: [], agents: [], models: [], current: { agent: "", model: null } };
  let catalogLoadedAt = 0;
  let catalogLoading = null;

  const popover = _el(document, "div", "studio-slash-popover");
  popover.id = "studio-slash-popover";
  popover.setAttribute("role", "listbox");
  popover.setAttribute("aria-label", "Slash commands");
  popover.hidden = true;

  const picker = _el(document, "div", "studio-slash-picker");
  picker.id = "studio-slash-picker";
  picker.setAttribute("role", "dialog");
  picker.setAttribute("aria-label", "Command picker");
  picker.hidden = true;

  const card = _el(document, "section", "studio-slash-card");
  card.id = "studio-slash-card";
  card.setAttribute("role", "region");
  card.setAttribute("aria-label", "Command output");
  card.hidden = true;

  // Insert overlays right at the top of #workspace-studio-composer (above .compose)
  composerMount.insertBefore(card, composerMount.firstChild);
  composerMount.insertBefore(picker, composerMount.firstChild);
  composerMount.insertBefore(popover, composerMount.firstChild);

  // Add compact "/" trigger button beside "Attach" inside .studio-compose-foot
  const foot = composer?.composeEl?.querySelector?.(".studio-compose-foot")
    ?? composerMount.querySelector?.(".studio-compose-foot");
  if (foot) {
    const slashBtn = _el(document, "button", "studio-slash-btn", "/");
    slashBtn.type = "button";
    slashBtn.id = "studio-slash-trigger";
    slashBtn.title = "Slash commands (/)";
    slashBtn.setAttribute("aria-label", "Open slash commands");
    slashBtn.addEventListener("click", ev => {
      if (!ev.isTrusted || !alive()) return;
      const cur = composer.getText();
      if (cur.startsWith("/") && !popover.hidden) {
        hidePopover();
        composer.focus();
      } else {
        composer.setText("/");
      }
    });
    const leftGroup = _el(document, "div", "studio-compose-tools");
    const first = foot.firstChild;
    if (first) {
      foot.insertBefore(leftGroup, first);
      leftGroup.append(first, slashBtn);
    }
  }

  let visibleItems = [];
  let selectedIdx = 0;

  async function ensureCatalog(force = false, { direct = false } = {}) {
    const now = Date.now();
    if (!force && catalogLoadedAt > 0 && now - catalogLoadedAt < 30000) return catalog;
    if (catalogLoading) return catalogLoading;
    catalogLoading = (async () => {
      try {
        const res = direct ? await action(12, "") : await runLive(12, "", { wait: true });
        if (res && typeof res === "object" && Array.isArray(res.commands)) {
          catalog = {
            commands: res.commands,
            skills: Array.isArray(res.skills) ? res.skills : [],
            agents: Array.isArray(res.agents) ? res.agents : [],
            models: Array.isArray(res.models) ? res.models : [],
            current: res.current && typeof res.current === "object" ? res.current : { agent: "", model: null },
          };
          catalogLoadedAt = Date.now();
        }
      } catch { /* retain previous catalog */ }
      finally { catalogLoading = null; }
      return catalog;
    })();
    return catalogLoading;
  }

  function allCommands() {
    const out = [...BUILTIN_COMMANDS];
    const seen = new Set(BUILTIN_COMMANDS.map(c => c.name));
    for (const sc of catalog.commands) {
      if (!sc?.name || seen.has(sc.name)) continue;
      seen.add(sc.name);
      const isMcp = sc.name.includes(":");
      out.push({
        name: sc.name,
        aliases: [],
        takesArgs: true,
        argHint: "[args]",
        badge: isMcp ? "MCP" : "Command",
        desc: sc.description || (isMcp ? "MCP server prompt" : "OpenCode command"),
        server: true,
      });
    }
    return out;
  }

  function hidePopover() {
    popover.hidden = true;
    popover.replaceChildren();
    visibleItems = [];
    selectedIdx = 0;
  }

  function hidePicker() {
    picker.hidden = true;
    picker.replaceChildren();
  }

  function hideCard() {
    card.hidden = true;
    card.replaceChildren();
  }

  function showCard(titleText, bodyNode) {
    hidePicker();
    hidePopover();
    const head = _el(document, "div", "studio-slash-card-head");
    const title = _el(document, "strong", "", titleText);
    const closeBtn = _el(document, "button", "studio-slash-card-close", "×");
    closeBtn.type = "button";
    closeBtn.setAttribute("aria-label", "Close command output");
    closeBtn.addEventListener("click", ev => { if (ev.isTrusted) hideCard(); });
    head.append(title, closeBtn);
    const body = _el(document, "div", "studio-slash-card-body");
    body.append(bodyNode);
    card.replaceChildren(head, body);
    card.hidden = false;
  }

  function renderPopover(query) {
    visibleItems = rankSlashCommands(allCommands(), query).slice(0, 40);
    if (visibleItems.length === 0) {
      hidePopover();
      return;
    }
    if (selectedIdx >= visibleItems.length) selectedIdx = 0;
    const rows = visibleItems.map((item, idx) => {
      const btn = _el(document, "button", "studio-slash-option");
      btn.type = "button";
      btn.setAttribute("role", "option");
      btn.setAttribute("aria-selected", String(idx === selectedIdx));
      if (idx === selectedIdx) btn.classList.add("is-selected");
      const left = _el(document, "span", "studio-slash-opt-main");
      const cmdName = _el(document, "span", "studio-slash-opt-name", `/${item.name}`);
      left.append(cmdName);
      if (item.argHint) left.append(_el(document, "span", "studio-slash-opt-arg", item.argHint));
      if (item.desc) left.append(_el(document, "span", "studio-slash-opt-desc", item.desc));
      const badge = _el(
        document,
        "span",
        `studio-slash-badge is-${item.badge.toLowerCase().replace(/[^a-z]/g, "")}`,
        item.badge,
      );
      btn.append(left, badge);
      btn.addEventListener("mousedown", ev => { ev.preventDefault(); });
      btn.addEventListener("click", ev => {
        if (!ev.isTrusted || !alive()) return;
        selectedIdx = idx;
        void acceptPopoverItem(item);
      });
      return btn;
    });
    popover.replaceChildren(...rows);
    popover.hidden = false;
  }

  async function acceptPopoverItem(item) {
    hidePopover();
    if (!item) return;
    if (item.takesArgs || item.server) {
      composer.setText(`/${item.name} `);
      return;
    }
    // Zero-arg built-in command or picker command runs immediately through composerSend.
    composer.setText(`/${item.name}`, { focusEditor: false });
    hidePopover();
    await composer.triggerSend();
  }

  function onInput(text) {
    if (typeof text !== "string" || !text.startsWith("/") || text.includes("\n")) {
      hidePopover();
      return;
    }
    // Only show autocomplete while typing the command token (before first space)
    if (/\s/u.test(text)) {
      hidePopover();
      return;
    }
    const query = text.slice(1);
    selectedIdx = 0;
    renderPopover(query);
    if (Date.now() - catalogLoadedAt > 30000) {
      void ensureCatalog(false).then(() => {
        if (alive() && composer.getText() === text) renderPopover(query);
      });
    }
  }

  function onKeyDown(ev) {
    if (!picker.hidden && ev.key === "Escape") {
      ev.preventDefault();
      hidePicker();
      composer.focus();
      return true;
    }
    // Never intercept Enter/navigation once arguments (whitespace) are already typed.
    if (!popover.hidden && /\s/u.test(composer.getText())) {
      hidePopover();
      return false;
    }
    if (popover.hidden) {
      if (ev.key === "Escape" && !card.hidden) {
        ev.preventDefault();
        hideCard();
        return true;
      }
      return false;
    }
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      selectedIdx = (selectedIdx + 1) % visibleItems.length;
      renderPopover(composer.getText().slice(1));
      return true;
    }
    if (ev.key === "ArrowUp") {
      ev.preventDefault();
      selectedIdx = (selectedIdx - 1 + visibleItems.length) % visibleItems.length;
      renderPopover(composer.getText().slice(1));
      return true;
    }
    if (ev.key === "Escape") {
      ev.preventDefault();
      hidePopover();
      return true;
    }
    if (ev.key === "Tab") {
      ev.preventDefault();
      const item = visibleItems[selectedIdx];
      if (item) {
        hidePopover();
        composer.setText(item.takesArgs || item.server || item.picker ? `/${item.name} ` : `/${item.name}`);
      }
      return true;
    }
    if (ev.key === "Enter" && !ev.shiftKey && !ev.ctrlKey && !ev.altKey && !ev.metaKey) {
      const item = visibleItems[selectedIdx];
      if (item) {
        ev.preventDefault();
        void acceptPopoverItem(item);
        return true;
      }
    }
    return false;
  }

  function openModelPicker() {
    hidePopover();
    hideCard();
    const head = _el(document, "div", "studio-slash-picker-head");
    head.append(_el(document, "strong", "", "Select model"));
    const closeBtn = _el(document, "button", "studio-slash-card-close", "×");
    closeBtn.type = "button";
    closeBtn.setAttribute("aria-label", "Close model picker");
    closeBtn.addEventListener("click", ev => { if (ev.isTrusted) { hidePicker(); composer.focus(); } });
    head.append(closeBtn);
    const filter = _el(document, "input", "studio-slash-picker-filter");
    filter.type = "search";
    filter.placeholder = "Filter models by provider or name…";
    filter.autocomplete = "off";
    const listEl = _el(document, "div", "studio-slash-picker-list");
    let focusedIdx = 0;
    let filtered = [];

    const applyModel = async (m, variant = null) => {
      const ref = { providerID: m.providerID, id: m.id, ...(variant ? { variant } : {}) };
      hidePicker();
      if (isDraft()) {
        setDraftModel(ref);
        composer.setNotice(`Draft model set to ${ref.providerID}/${ref.id}${variant ? `#${variant}` : ""}.`);
        composer.focus();
        return;
      }
      composer.setNotice("Updating model…");
      const res = await runLive(13, JSON.stringify({ action: "model", model: ref }), { priority: true });
      if (res?.ok) {
        catalog.current.model = ref;
        composer.setNotice(res.message || "Model updated.");
        refreshSidebar?.();
      } else {
        composer.setNotice(res?.message || "Could not update model.");
      }
      composer.focus();
    };

    const draw = () => {
      const q = filter.value.trim().toLowerCase();
      filtered = catalog.models.filter(m =>
        !q || m.name.toLowerCase().includes(q) || m.id.toLowerCase().includes(q) ||
        m.providerID.toLowerCase().includes(q) || (m.providerName || "").toLowerCase().includes(q),
      ).slice(0, 60);
      if (focusedIdx >= filtered.length) focusedIdx = 0;
      if (filtered.length === 0) {
        listEl.replaceChildren(_el(document, "p", "studio-slash-empty", "No matching models available."));
        return;
      }
      const curM = isDraft() ? (getDraftPrefs?.()?.model ?? null) : catalog.current?.model;
      const nodes = filtered.map((m, i) => {
        const row = _el(document, "div", "studio-slash-pick-row");
        if (i === focusedIdx) row.classList.add("is-selected");
        const isCurrent = curM && curM.providerID === m.providerID && curM.id === m.id;
        const mainBtn = _el(document, "button", "studio-slash-pick-btn");
        mainBtn.type = "button";
        const label = _el(document, "span", "studio-slash-pick-title", m.name);
        const sub = _el(document, "small", "studio-slash-pick-sub", `${m.providerName || m.providerID} · ${m.providerID}/${m.id}`);
        mainBtn.append(label, sub);
        if (isCurrent) mainBtn.append(_el(document, "span", "studio-slash-badge is-current", "Current"));
        mainBtn.addEventListener("click", ev => { if (ev.isTrusted) void applyModel(m); });
        row.append(mainBtn);
        if (Array.isArray(m.variants) && m.variants.length > 0) {
          const vbar = _el(document, "div", "studio-slash-variants");
          for (const v of m.variants) {
            const vb = _el(document, "button", "studio-slash-variant-btn", v);
            vb.type = "button";
            if (isCurrent && curM.variant === v) vb.classList.add("is-active");
            vb.addEventListener("click", ev => { if (ev.isTrusted) void applyModel(m, v); });
            vbar.append(vb);
          }
          row.append(vbar);
        }
        return row;
      });
      listEl.replaceChildren(...nodes);
    };

    filter.addEventListener("input", draw);
    filter.addEventListener("keydown", ev => {
      if (!ev.isTrusted) return;
      if (ev.key === "Escape") { ev.preventDefault(); hidePicker(); composer.focus(); }
      else if (ev.key === "ArrowDown" && filtered.length) { ev.preventDefault(); focusedIdx = (focusedIdx + 1) % filtered.length; draw(); }
      else if (ev.key === "ArrowUp" && filtered.length) { ev.preventDefault(); focusedIdx = (focusedIdx - 1 + filtered.length) % filtered.length; draw(); }
      else if (ev.key === "Enter" && filtered[focusedIdx]) { ev.preventDefault(); void applyModel(filtered[focusedIdx]); }
    });
    picker.replaceChildren(head, filter, listEl);
    picker.hidden = false;
    draw();
    filter.focus();
  }

  function openSimplePicker(titleText, items, { currentId = "", onPick }) {
    hidePopover();
    hideCard();
    const head = _el(document, "div", "studio-slash-picker-head");
    head.append(_el(document, "strong", "", titleText));
    const closeBtn = _el(document, "button", "studio-slash-card-close", "×");
    closeBtn.type = "button";
    closeBtn.setAttribute("aria-label", `Close ${titleText}`);
    closeBtn.addEventListener("click", ev => { if (ev.isTrusted) { hidePicker(); composer.focus(); } });
    head.append(closeBtn);
    const filter = _el(document, "input", "studio-slash-picker-filter");
    filter.type = "search";
    filter.placeholder = `Filter ${titleText.toLowerCase()}…`;
    filter.autocomplete = "off";
    const listEl = _el(document, "div", "studio-slash-picker-list");
    let focusedIdx = 0;
    let filtered = [];

    const draw = () => {
      const q = filter.value.trim().toLowerCase();
      filtered = items.filter(it =>
        !q || it.id.toLowerCase().includes(q) || (it.name || "").toLowerCase().includes(q) ||
        (it.description || "").toLowerCase().includes(q),
      ).slice(0, 60);
      if (focusedIdx >= filtered.length) focusedIdx = 0;
      if (filtered.length === 0) {
        listEl.replaceChildren(_el(document, "p", "studio-slash-empty", "No matching entries."));
        return;
      }
      listEl.replaceChildren(...filtered.map((it, i) => {
        const btn = _el(document, "button", "studio-slash-pick-btn studio-slash-pick-row");
        btn.type = "button";
        if (i === focusedIdx) btn.classList.add("is-selected");
        const title = _el(document, "span", "studio-slash-pick-title", it.name || it.id);
        const sub = _el(document, "small", "studio-slash-pick-sub", it.description || it.id);
        btn.append(title, sub);
        if (it.mode) btn.append(_el(document, "span", "studio-slash-badge is-command", it.mode));
        if (currentId && it.id === currentId) btn.append(_el(document, "span", "studio-slash-badge is-current", "Current"));
        btn.addEventListener("click", ev => { if (ev.isTrusted) { hidePicker(); void onPick(it); } });
        return btn;
      }));
    };

    filter.addEventListener("input", draw);
    filter.addEventListener("keydown", ev => {
      if (!ev.isTrusted) return;
      if (ev.key === "Escape") { ev.preventDefault(); hidePicker(); composer.focus(); }
      else if (ev.key === "ArrowDown" && filtered.length) { ev.preventDefault(); focusedIdx = (focusedIdx + 1) % filtered.length; draw(); }
      else if (ev.key === "ArrowUp" && filtered.length) { ev.preventDefault(); focusedIdx = (focusedIdx - 1 + filtered.length) % filtered.length; draw(); }
      else if (ev.key === "Enter" && filtered[focusedIdx]) { ev.preventDefault(); hidePicker(); void onPick(filtered[focusedIdx]); }
    });
    picker.replaceChildren(head, filter, listEl);
    picker.hidden = false;
    draw();
    filter.focus();
  }

  function showHelpCard() {
    const wrap = _el(document, "div", "studio-slash-help");
    const groups = [
      ["Built-in & Studio commands", BUILTIN_COMMANDS],
      ["OpenCode server & MCP commands", allCommands().filter(c => c.server)],
    ];
    for (const [heading, rows] of groups) {
      if (rows.length === 0) continue;
      wrap.append(_el(document, "p", "studio-rail-section", heading));
      const grid = _el(document, "div", "studio-slash-help-grid");
      for (const item of rows) {
        const btn = _el(document, "button", "studio-slash-help-item");
        btn.type = "button";
        btn.append(
          _el(document, "code", "", `/${item.name}${item.argHint ? " " + item.argHint : ""}`),
          _el(document, "span", "", item.desc || ""),
        );
        btn.addEventListener("click", ev => {
          if (!ev.isTrusted) return;
          hideCard();
          void acceptPopoverItem(item);
        });
        grid.append(btn);
      }
      wrap.append(grid);
    }
    wrap.append(_el(document, "p", "studio-slash-help-tip", "Tip: Prefix a single line with ! to run a session shell command."));
    showCard("Slash commands", wrap);
  }

  function triggerDownload(filename, content) {
    try {
      const win = document.defaultView;
      if (!win?.URL?.createObjectURL || typeof Blob !== "function") return false;
      const blob = new Blob([content], { type: "application/json;charset=utf-8" });
      const href = win.URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = href;
      a.download = filename;
      document.body?.appendChild?.(a);
      a.click();
      a.remove?.();
      setTimeout(() => win.URL.revokeObjectURL(href), 2000);
      return true;
    } catch { return false; }
  }

  async function executeSlash(rawText, files = [], onProgress = null) {
    hidePopover();
    const trimmed = String(rawText || "").trim();

    // Optional !command shell mode (matching native OpenCode TUI)
    if (trimmed.startsWith("!") && !trimmed.includes("\n") && trimmed.length > 1) {
      const shellCommand = trimmed.slice(1).trim();
      if (!shellCommand) return { status: "refused", message: "Shell command is empty." };
      if (isDraft()) {
        const dp = getDraftPrefs?.() || {};
        const res = await action(14, JSON.stringify({
          action: "create_and_send",
          shellCommand,
          ...(dp.model ? { model: dp.model } : {}),
          ...(dp.agent ? { agent: dp.agent } : {}),
        }));
        if (res?.switchSession) {
          const errMsg = res.status === "queued" ? "" : (res.message || "Shell command could not be confirmed.");
          promoteDraftSession(res.switchSession, res.session || null, { noticeMessage: errMsg });
          void refreshRail({ wait: true });
          void refreshSidebar?.();
        }
        if (res?.status === "queued") markChatActive();
        return res || { status: "refused", message: "Could not run shell command." };
      }
      const res = await action(13, JSON.stringify({ action: "shell", command: shellCommand }));
      if (res?.status === "queued") markChatActive();
      return res?.ok
        ? { status: "queued", message: res.message || "Shell command queued." }
        : { status: res?.status || "refused", message: res?.message || "Shell command failed." };
    }

    const parsed = parseSlashInput(trimmed);
    if (!parsed) return null;
    const { name, args } = parsed;
    const builtin = _BUILTIN_LOOKUP.get(name.toLowerCase());

    if (builtin) {
      switch (builtin.name) {
        case "new":
          openNewChatDraft();
          return { status: "handled", message: "Creating new session…" };
        case "status":
          openInspectorTab("status");
          return { status: "handled", message: "" };
        case "sessions":
          focusRailSearch();
          return { status: "handled", message: "" };
        case "settings":
          openInspectorTab("settings");
          return { status: "handled", message: "" };
        case "help":
          await ensureCatalog(false, { direct: true });
          showHelpCard();
          return { status: "handled", message: "" };
        case "reload": {
          const res = await action(13, JSON.stringify({ action: "reload" }));
          if (res?.ok) await ensureCatalog(true, { direct: true });
          return { status: res?.ok ? "handled" : "refused", message: res?.message || "Reload failed." };
        }
        case "mcps": {
          const res = await action(13, JSON.stringify({ action: "mcps" }));
          if (!res?.ok) return { status: "refused", message: res?.message || "Could not load MCP status." };
          const wrap = _el(document, "div", "studio-slash-list");
          if (!res.servers?.length) {
            wrap.append(_el(document, "p", "studio-slash-empty", "No MCP servers configured in this workspace."));
          } else {
            for (const s of res.servers) {
              const row = _el(document, "div", "studio-slash-kv");
              row.append(
                _el(document, "strong", "", s.title ? `${s.name} (${s.title})` : s.name),
                _el(document, "span", `studio-slash-badge is-${s.status === "connected" ? "current" : "command"}`, s.status),
              );
              wrap.append(row);
            }
          }
          showCard("MCP servers", wrap);
          return { status: "handled", message: "" };
        }
        case "model": {
          await ensureCatalog(true, { direct: true });
          if (!args) {
            openModelPicker();
            return { status: "handled", message: "" };
          }
          const [spec, variant] = args.split("#", 2);
          const tokenRe = /^[A-Za-z0-9_.:/@+-]{1,200}$/u;
          const slash = spec.indexOf("/");
          let found = null;
          if (slash > 0) {
            const pid = spec.slice(0, slash), mid = spec.slice(slash + 1);
            if (!tokenRe.test(pid) || !tokenRe.test(mid)) {
              return { status: "refused", message: "Invalid model identifier." };
            }
            found = catalog.models.find(m => m.providerID === pid && m.id === mid)
              || { providerID: pid, id: mid };
          } else {
            const low = spec.toLowerCase();
            found = catalog.models.find(m => m.id.toLowerCase() === low || m.name.toLowerCase() === low)
              || catalog.models.find(m => m.id.toLowerCase().includes(low) || m.name.toLowerCase().includes(low));
          }
          if (variant && !tokenRe.test(variant)) {
            return { status: "refused", message: "Invalid model variant." };
          }
          if (!found) return { status: "refused", message: `Model "${args}" not found. Run /models to browse.` };
          const ref = { providerID: found.providerID, id: found.id, ...(variant ? { variant } : {}) };
          if (isDraft()) {
            setDraftModel(ref);
            return { status: "handled", message: `Draft model set to ${ref.providerID}/${ref.id}${variant ? `#${variant}` : ""}.` };
          }
          const res = await action(13, JSON.stringify({ action: "model", model: ref }));
          if (res?.ok) { catalog.current.model = ref; refreshSidebar?.(); }
          return { status: res?.ok ? "handled" : "refused", message: res?.message || "Could not update model." };
        }
        case "agent": {
          await ensureCatalog(true, { direct: true });
          if (!args) {
            openSimplePicker("Select agent", catalog.agents, {
              currentId: isDraft() ? (getDraftPrefs?.()?.agent || "") : (catalog.current?.agent || ""),
              onPick: async a => {
                if (isDraft()) {
                  setDraftAgent(a.id);
                  composer.setNotice(`Draft agent set to ${a.id}.`);
                  composer.focus();
                  return;
                }
                const res = await runLive(13, JSON.stringify({ action: "agent", agent: a.id }), { priority: true });
                if (res?.ok) catalog.current.agent = a.id;
                composer.setNotice(res?.message || "Could not update agent.");
                composer.focus();
              },
            });
            return { status: "handled", message: "" };
          }
          if (!/^[A-Za-z0-9_.:/@+-]{1,128}$/u.test(args)) {
            return { status: "refused", message: "Invalid agent name." };
          }
          if (isDraft()) {
            setDraftAgent(args);
            return { status: "handled", message: `Draft agent set to ${args}.` };
          }
          const res = await action(13, JSON.stringify({ action: "agent", agent: args }));
          if (res?.ok) catalog.current.agent = args;
          return { status: res?.ok ? "handled" : "refused", message: res?.message || "Could not update agent." };
        }
        case "skill": {
          await ensureCatalog(true, { direct: true });
          if (!args) {
            openSimplePicker("Load skill", catalog.skills, {
              onPick: async s => {
                if (isDraft()) {
                  composer.setNotice("Send a message first or open an existing session to load a skill.");
                  return;
                }
                const res = await runLive(13, JSON.stringify({ action: "skill", id: s.id }), { priority: true });
                if (res?.ok) markChatActive();
                composer.setNotice(res?.message || "Could not load skill.");
                composer.focus();
              },
            });
            return { status: "handled", message: "" };
          }
          if (isDraft()) return { status: "refused", message: "Open or start a session before loading a skill." };
          const res = await action(13, JSON.stringify({ action: "skill", id: args }));
          if (res?.ok) markChatActive();
          return {
            status: res?.ok ? "queued" : (res?.status || "refused"),
            message: res?.message || "Could not load skill.",
          };
        }
        case "rename": {
          if (isDraft()) return { status: "refused", message: "Send a first message before renaming a new chat." };
          if (!args) return { status: "refused", message: "Usage: /rename <new title>" };
          const res = await action(13, JSON.stringify({ action: "rename", title: args }));
          if (res?.ok) {
            renameSessionLocal(getSessionId(), res.title || args);
            void reloadTranscript();
            void refreshRail({ wait: false });
          }
          return { status: res?.ok ? "handled" : "refused", message: res?.message || "Could not rename session." };
        }
        case "compact": {
          if (isDraft()) return { status: "refused", message: "Nothing to compact in an empty draft." };
          const res = await action(13, JSON.stringify({ action: "compact" }));
          if (res?.ok) markChatActive();
          return {
            status: res?.ok ? "queued" : (res?.status || "refused"),
            message: res?.message || "Could not compact session.",
          };
        }
        case "abort": {
          if (isDraft()) return { status: "handled", message: "Draft session is idle." };
          const res = await action(13, JSON.stringify({ action: "interrupt" }));
          if (res?.ok) void reloadTranscript();
          return { status: res?.ok ? "handled" : "refused", message: res?.message || "Could not interrupt session." };
        }
        case "undo": {
          if (isDraft()) return { status: "refused", message: "Nothing to undo in an empty draft." };
          const res = await action(13, JSON.stringify({ action: "undo" }));
          if (res?.ok) void reloadTranscript();
          return { status: res?.ok ? "handled" : "refused", message: res?.message || "Could not undo." };
        }
        case "redo": {
          if (isDraft()) return { status: "refused", message: "Nothing to redo in an empty draft." };
          const res = await action(13, JSON.stringify({ action: "redo" }));
          if (res?.ok) void reloadTranscript();
          return { status: res?.ok ? "handled" : "refused", message: res?.message || "Could not redo." };
        }
        case "fork": {
          if (isDraft()) return { status: "refused", message: "Send a message before forking a draft." };
          const res = await action(13, JSON.stringify({ action: "fork" }));
          if (res?.ok && res.switchSession) {
            promoteDraftSession(res.switchSession, { id: res.switchSession, title: res.title || res.switchSession });
            void switchSession(res.switchSession, res.title || "");
            void refreshRail({ wait: false });
          }
          return { status: res?.ok ? "handled" : "refused", message: res?.message || "Could not fork session." };
        }
        case "diff": {
          if (isDraft()) return { status: "refused", message: "No diffs in an empty draft." };
          const res = await action(13, JSON.stringify({ action: "diff" }));
          if (!res?.ok) return { status: "refused", message: res?.message || "Could not load session diff." };
          const wrap = _el(document, "div", "studio-slash-list");
          if (!res.files?.length) {
            wrap.append(_el(document, "p", "studio-slash-empty", "No modified files in this session."));
          } else {
            for (const f of res.files) {
              const det = _el(document, "details", "studio-slash-diff-item");
              const sum = _el(document, "summary", "studio-slash-kv");
              sum.append(
                _el(document, "code", "", f.file),
                _el(document, "span", "studio-slash-diff-stat", `+${f.additions} / -${f.deletions}`),
              );
              det.append(sum);
              if (f.patch) det.append(_el(document, "pre", "studio-slash-diff-pre", f.patch));
              wrap.append(det);
            }
          }
          showCard(`Session diff (${res.files?.length || 0} file(s))`, wrap);
          return { status: "handled", message: "" };
        }
        case "btw": {
          if (isDraft()) return { status: "refused", message: "Open a session before asking a /btw side question." };
          if (!args) return { status: "refused", message: "Usage: /btw <side question>" };
          composer.setNotice("Asking side question (/btw)…");
          const res = await action(13, JSON.stringify({ action: "btw", prompt: args }));
          if (!res?.ok) return { status: "refused", message: res?.message || "Side question failed." };
          const wrap = _el(document, "div", "studio-slash-btw");
          wrap.append(_el(document, "p", "studio-slash-btw-q", `Q: ${res.prompt || args}`));
          wrap.append(renderMarkdown ? renderMarkdown(document, res.text || "") : _el(document, "p", "", res.text || ""));
          if (typeof res.cost === "number" && res.cost > 0) {
            wrap.append(_el(document, "small", "studio-slash-btw-cost", `Side question (not added to history) · $${res.cost.toFixed(4)}`));
          }
          showCard("Side answer (/btw)", wrap);
          return { status: "handled", message: "" };
        }
        case "export": {
          if (isDraft()) return { status: "refused", message: "Nothing to export in an empty draft." };
          const res = await action(13, JSON.stringify({ action: "export" }));
          if (!res?.ok) return { status: "refused", message: res?.message || "Export failed." };
          const serialized = typeof res.content === "string"
            ? res.content
            : JSON.stringify(res.data ?? {}, null, 2);
          const downloaded = triggerDownload(res.filename || "session.json", serialized);
          return {
            status: "handled",
            message: downloaded ? `Downloaded ${res.filename}.` : "Export prepared (browser download blocked).",
          };
        }
      }
    }

    // Tier A: OpenCode server / custom / MCP command via POST /api/session/{id}/command
    if (isDraft()) {
      const dp = getDraftPrefs?.() || {};
      const payload = {
        action: "create_and_send",
        commandName: name,
        text: args,
        ...(Array.isArray(files) && files.length > 0 ? { files } : {}),
        ...(dp.model ? { model: dp.model } : {}),
        ...(dp.agent ? { agent: dp.agent } : {}),
      };
      const res = await action(14, JSON.stringify(payload), null, onProgress);
      if (res?.switchSession) {
        const errMsg = res.status === "queued" ? "" : (res.message || `Command /${name} could not be confirmed.`);
        promoteDraftSession(res.switchSession, res.session || null, { noticeMessage: errMsg });
        void refreshRail({ wait: true });
        void refreshSidebar?.();
      }
      if (res?.status === "queued") markChatActive();
      return res || { status: "refused", message: `Could not run /${name}.` };
    }
    const payload = {
      action: "command",
      name,
      text: args,
      ...(Array.isArray(files) && files.length > 0 ? { files } : {}),
    };
    const res = await action(13, JSON.stringify(payload), null, onProgress);
    if (res?.status === "queued") markChatActive();
    return res?.ok
      ? { status: "queued", message: res.message || `Ran /${name}.` }
      : { status: res?.status || "refused", message: res?.message || `Command /${name} failed.` };
  }

  return Object.freeze({
    onInput,
    onKeyDown,
    executeSlash,
    ensureCatalog,
    hideAll: () => { hidePopover(); hidePicker(); hideCard(); },
  });
}

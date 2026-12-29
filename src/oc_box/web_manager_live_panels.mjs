// Live Studio interactive Status dashboard (auto-updating TUI-grade graphical cards +
// live CPU/memory/PIDs limit editing) and full TUI-parity live Settings panel.

const svgNS = "http://www.w3.org/2000/svg";
const byteUnits = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
const GIB = 1024 ** 3;

export function makeSkeleton(document, count = 4, variant = "lines") {
  const wrap = document.createElement("div");
  wrap.className = `studio-skel studio-skel-${variant}`;
  wrap.setAttribute("aria-hidden", "true");
  for (let i = 0; i < count; i += 1) {
    const item = document.createElement("div");
    item.className = variant === "cards" ? "studio-skel-card" : "studio-skel-row";
    if (variant === "chat") {
      const a = document.createElement("div");
      a.className = "studio-skel-line is-short";
      const b = document.createElement("div");
      b.className = "studio-skel-line";
      const c = document.createElement("div");
      c.className = "studio-skel-line is-med";
      item.append(a, b, c);
    } else if (variant === "cards") {
      const h = document.createElement("div");
      h.className = "studio-skel-line is-short";
      const b = document.createElement("div");
      b.className = "studio-skel-line";
      const c = document.createElement("div");
      c.className = "studio-skel-line is-med";
      item.append(h, b, c);
    } else {
      const line = document.createElement("div");
      line.className = i % 2 === 0 ? "studio-skel-line" : "studio-skel-line is-med";
      item.append(line);
    }
    wrap.append(item);
  }
  return wrap;
}

function fmtBytes(v) {
  if (typeof v !== "number" || !Number.isFinite(v) || v < 0) return "n/a";
  if (v < 1024) return `${Math.round(v)} B`;
  let s = v, u = 0;
  while (s >= 1024 && u < byteUnits.length - 1) { s /= 1024; u += 1; }
  return `${s.toFixed(s >= 100 ? 1 : 2)} ${byteUnits[u]}`;
}

function fmtUptime(v) {
  if (typeof v !== "number" || !Number.isFinite(v) || v < 0) return "n/a";
  if (v < 60) return `${Math.floor(v)}s`;
  const d = Math.floor(v / 86400), h = Math.floor((v % 86400) / 3600);
  const m = Math.floor((v % 3600) / 60), s = Math.floor(v % 60);
  return d ? `${d}d ${h}h ${m}m` : h ? `${h}h ${m}m ${s}s` : `${m}m ${s}s`;
}

const fmtPct = v => (typeof v === "number" && Number.isFinite(v)) ? `${(Math.round(v * 10) / 10).toFixed(1)}%` : "n/a";
const clampPct = v => (typeof v === "number" && Number.isFinite(v)) ? Math.max(0, Math.min(100, v)) : 0;
const toneFor = pct => pct >= 90 ? "crit" : pct >= 75 ? "warn" : "ok";

function setText(node, text) {
  if (node.textContent !== text) node.textContent = text;
}

// Reconcile direct children supplied by the component. Leave nodes already in
// place attached, so unrelated updates preserve focus and browser state.
function orderChildren(parent, nodes) {
  const wanted = new Set(nodes);
  for (const child of Array.from(parent.children)) {
    if (!wanted.has(child)) parent.removeChild(child);
  }
  for (const [index, node] of nodes.entries()) {
    const before = parent.children[index] ?? null;
    if (node === before) continue;
    if (node.parentNode === parent && typeof parent.moveBefore === "function") parent.moveBefore(node, before);
    else parent.insertBefore(node, before);
  }
}

function makeSparkline(document, colorClass) {
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("class", `studio-spark studio-spark-${colorClass}`);
  svg.setAttribute("viewBox", "0 0 180 34");
  svg.setAttribute("preserveAspectRatio", "none");
  svg.setAttribute("aria-hidden", "true");
  const area = document.createElementNS(svgNS, "polygon");
  area.setAttribute("class", "studio-spark-fill");
  const line = document.createElementNS(svgNS, "polyline");
  line.setAttribute("class", "studio-spark-line");
  svg.append(area, line);
  return { svg, update(values) {
    if (values.length < 2) return;
    const step = 180 / (values.length - 1);
    const coords = values.map((v, i) => {
      const x = (i * step).toFixed(1);
      const y = (32 - (clampPct(v) / 100) * 28).toFixed(1);
      return `${x},${y}`;
    });
    const points = coords.join(" ");
    if (line.getAttribute("points") !== points) {
      area.setAttribute("points", `0,34 ${points} 180,34`);
      line.setAttribute("points", points);
    }
  } };
}

function makeGauge(document) {
  const wrap = document.createElement("div");
  wrap.className = "studio-gauge";
  const fill = document.createElement("div");
  wrap.append(fill);
  return { wrap, update(pct) {
    const className = `studio-gauge-fill studio-tone-${toneFor(pct)}`;
    const width = `${clampPct(pct).toFixed(1)}%`;
    if (fill.className !== className) fill.className = className;
    if (fill.style.width !== width) fill.style.width = width;
  } };
}

export function mountLiveStudioPanels({
  document, mainEl, status, alive, runLive, listenerOptions, onDashboardPrefsChange = null,
}) {
  const livePrefs = { autoRefresh: true, intervalSec: 2, theme: "navy", inlineTimestamps: true, sessionBlink: true };

  function applyDashboardPrefs(raw) {
    if (!raw || typeof raw !== "object") return;
    const previousAutoRefresh = livePrefs.autoRefresh;
    const previousInterval = livePrefs.intervalSec;
    if (typeof raw.auto_refresh === "boolean") livePrefs.autoRefresh = raw.auto_refresh;
    if (typeof raw.refresh_interval === "number" && Number.isFinite(raw.refresh_interval)) {
      livePrefs.intervalSec = Math.max(1, Math.min(60, Math.round(raw.refresh_interval)));
    }
    if (raw.theme === "navy" || raw.theme === "slate" || raw.theme === "contrast") {
      livePrefs.theme = raw.theme;
    }
    if (typeof raw.inline_timestamps === "boolean") {
      livePrefs.inlineTimestamps = raw.inline_timestamps;
    }
    if (typeof raw.session_blink === "boolean") {
      livePrefs.sessionBlink = raw.session_blink;
    }
    if (document.documentElement?.dataset) {
      document.documentElement.dataset.studioTheme = livePrefs.theme;
    }
    onDashboardPrefsChange?.({ ...livePrefs });
    updateLiveBar();
    if (livePrefs.autoRefresh !== previousAutoRefresh || livePrefs.intervalSec !== previousInterval) {
      restartStatusPoll(150);
    }
  }

  // 1. Live Auto-Updating TUI-Grade Status Dashboard (#studio-live-status)
  const liveStatusMount = document.createElement("section");
  liveStatusMount.id = "studio-live-status";
  liveStatusMount.setAttribute("aria-label", "Live workspace status");
  liveStatusMount.hidden = true;

  const statusBar = document.createElement("div");
  statusBar.className = "studio-live-bar";
  const livePill = document.createElement("span");
  livePill.className = "studio-live-pill";
  livePill.textContent = "● Live · updating";
  const statusStamp = document.createElement("span");
  statusStamp.className = "studio-live-stamp";
  const pauseBtn = document.createElement("button");
  pauseBtn.type = "button";
  pauseBtn.textContent = "Pause";
  const resetCardsBtn = document.createElement("button");
  resetCardsBtn.type = "button";
  resetCardsBtn.textContent = "Reset cards";
  const limitFeedback = document.createElement("p");
  limitFeedback.className = "studio-limit-feedback";
  limitFeedback.setAttribute("role", "status");
  statusBar.append(livePill, statusStamp, pauseBtn, resetCardsBtn);

  const cardTray = document.createElement("div");
  cardTray.className = "studio-card-tray";
  cardTray.hidden = true;

  const deck = document.createElement("div");
  deck.className = "studio-status-deck";
  liveStatusMount.append(statusBar, limitFeedback, cardTray, deck);

  const hist = { hostCpu: [], hostRam: [], wsCpu: [], wsRam: [] };
  const limitDraft = { cpu_cores: null, memory_bytes: null, pids: null };
  let applyingLimit = false;
  let workspaceMetrics = {};
  let effectiveLimits = {};
  let statusVisible = false;
  let statusTimer = null;
  let statusEpoch = 0;
  let statusInFlight = false;
  let statusVisibility = false;
  const wideLayout = document.defaultView?.matchMedia?.("(min-width: 1120px)");
  let maximizedId = null;
  const minimizedSet = new Set();
  const closedSet = new Set();
  let draggedId = null;

  const cardSpecs = [
    ["ws-cpu", "Workspace CPU"],
    ["ws-mem", "Workspace Memory"],
    ["ws-limits", "Limits & I/O"],
    ["ws-runtime", "Container & Runtime"],
    ["host-cpu", "Host CPU"],
    ["host-ram", "Host RAM"],
    ["host-fs", "Host Home FS"],
  ];
  const cardLabels = new Map(cardSpecs);
  const cardEls = new Map();

  function syncCardStates() {
    deck.dataset.maximized = maximizedId ? "true" : "false";
    const chips = [];
    for (const [id, rec] of cardEls) {
      const isClosed = closedSet.has(id);
      const isMin = !isClosed && minimizedSet.has(id) && maximizedId !== id;
      const isMax = !isClosed && maximizedId === id;
      rec.el.hidden = isClosed || isMin || (maximizedId !== null && !isMax);
      rec.el.classList.toggle("is-maximized", isMax);
      rec.el.classList.toggle("is-minimized", false);
      rec.body.hidden = false;
      rec.minBtn.textContent = "–";
      rec.minBtn.title = "Minimize card";
      rec.maxBtn.textContent = isMax ? "⤡" : "⤢";
      rec.maxBtn.title = isMax ? "Restore card" : "Maximize card";
      if (isMin || isClosed) {
        const chip = document.createElement("button");
        chip.type = "button";
        chip.className = isClosed ? "studio-tray-chip is-closed" : "studio-tray-chip";
        chip.textContent = `+ ${cardLabels.get(id)}${isClosed ? " (closed)" : ""}`;
        chip.title = isClosed ? `Reopen ${cardLabels.get(id)}` : `Restore minimized ${cardLabels.get(id)}`;
        chip.addEventListener("click", ev => {
          if (!ev.isTrusted) return;
          minimizedSet.delete(id);
          closedSet.delete(id);
          syncCardStates();
        });
        chips.push(chip);
      }
    }
    cardTray.replaceChildren(...chips);
    cardTray.hidden = chips.length === 0;
  }

  for (const [id, label] of cardSpecs) {
    const card = document.createElement("article");
    card.className = "studio-dash-card";
    card.dataset.cardId = id;
    const head = document.createElement("header");
    head.className = "studio-dash-head";
    head.draggable = true;
    const grip = document.createElement("span");
    grip.className = "studio-dash-grip";
    grip.textContent = "⋮⋮";
    grip.setAttribute("aria-hidden", "true");
    const titleEl = document.createElement("h3");
    titleEl.textContent = label;
    const ctrls = document.createElement("div");
    ctrls.className = "studio-dash-ctrls";
    const moveLeft = document.createElement("button");
    moveLeft.type = "button";
    moveLeft.textContent = "◀";
    moveLeft.title = "Move card left";
    moveLeft.setAttribute("aria-label", `Move ${label} left`);
    const moveRight = document.createElement("button");
    moveRight.type = "button";
    moveRight.textContent = "▶";
    moveRight.title = "Move card right";
    moveRight.setAttribute("aria-label", `Move ${label} right`);
    const minBtn = document.createElement("button");
    minBtn.type = "button";
    minBtn.textContent = "–";
    minBtn.setAttribute("aria-label", `Minimize ${label}`);
    const maxBtn = document.createElement("button");
    maxBtn.type = "button";
    maxBtn.textContent = "⤢";
    maxBtn.setAttribute("aria-label", `Maximize ${label}`);
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.textContent = "×";
    closeBtn.title = `Close ${label}`;
    closeBtn.setAttribute("aria-label", `Close ${label}`);
    ctrls.append(moveLeft, moveRight, minBtn, maxBtn, closeBtn);
    head.append(grip, titleEl, ctrls);
    const body = document.createElement("div");
    body.className = "studio-dash-body";
    body.append(makeSkeleton(document, 2, "sidebar"));
    const resizer = document.createElement("span");
    resizer.className = "studio-card-resizer";
    resizer.setAttribute("aria-hidden", "true");
    resizer.title = "Drag to resize card horizontally and vertically (double-click to reset)";
    card.append(head, body, resizer);

    resizer.addEventListener("pointerdown", ev => {
      if (!ev.isTrusted || ev.button !== 0 || card.classList.contains("is-maximized")) return;
      ev.preventDefault();
      ev.stopPropagation();
      const win = document.defaultView;
      const r = card.getBoundingClientRect();
      card.style.width = `${Math.round(r.width)}px`;
      if (!card.classList.contains("is-minimized")) card.style.height = `${Math.round(r.height)}px`;
      card.classList.add("is-custom-size");
      const start = { x: ev.clientX, y: ev.clientY, w: r.width, h: r.height };
      const onMove = me => {
        if (!(me.buttons & 1)) { onUp(); return; }
        const maxW = Math.max(220, deck.clientWidth || 1200);
        const nextW = Math.min(maxW, Math.max(200, Math.round(start.w + (me.clientX - start.x))));
        card.style.width = `${nextW}px`;
        if (!card.classList.contains("is-minimized")) {
          const nextH = Math.min(1200, Math.max(110, Math.round(start.h + (me.clientY - start.y))));
          card.style.height = `${nextH}px`;
        }
      };
      const onUp = () => {
        win?.removeEventListener("pointermove", onMove);
        win?.removeEventListener("pointerup", onUp);
        win?.removeEventListener("pointercancel", onUp);
        win?.removeEventListener("blur", onUp);
      };
      win?.addEventListener("pointermove", onMove);
      win?.addEventListener("pointerup", onUp);
      win?.addEventListener("pointercancel", onUp);
      win?.addEventListener("blur", onUp);
    });
    resizer.addEventListener("dblclick", ev => {
      if (!ev.isTrusted) return;
      card.style.width = "";
      card.style.height = "";
      card.classList.remove("is-custom-size");
    });

    moveLeft.addEventListener("click", ev => {
      if (!ev.isTrusted) return;
      if (card.previousElementSibling) deck.insertBefore(card, card.previousElementSibling);
    });
    moveRight.addEventListener("click", ev => {
      if (!ev.isTrusted) return;
      if (card.nextElementSibling) deck.insertBefore(card.nextElementSibling, card);
    });
    minBtn.addEventListener("click", ev => {
      if (!ev.isTrusted) return;
      if (maximizedId === id) maximizedId = null;
      if (minimizedSet.has(id)) minimizedSet.delete(id);
      else minimizedSet.add(id);
      syncCardStates();
    });
    maxBtn.addEventListener("click", ev => {
      if (!ev.isTrusted) return;
      maximizedId = maximizedId === id ? null : id;
      minimizedSet.delete(id);
      syncCardStates();
    });
    closeBtn.addEventListener("click", ev => {
      if (!ev.isTrusted) return;
      if (maximizedId === id) maximizedId = null;
      minimizedSet.delete(id);
      closedSet.add(id);
      syncCardStates();
    });
    head.addEventListener("dragstart", ev => {
      draggedId = id;
      card.classList.add("is-dragging");
      ev.dataTransfer?.setData("text/plain", id);
    });
    head.addEventListener("dragend", () => {
      draggedId = null;
      card.classList.remove("is-dragging");
      for (const rec of cardEls.values()) rec.el.classList.remove("is-drop-target");
    });
    card.addEventListener("dragover", ev => {
      if (!draggedId || draggedId === id) return;
      ev.preventDefault();
      card.classList.add("is-drop-target");
    });
    card.addEventListener("dragleave", () => card.classList.remove("is-drop-target"));
    card.addEventListener("drop", ev => {
      if (!draggedId || draggedId === id) return;
      ev.preventDefault();
      card.classList.remove("is-drop-target");
      const src = cardEls.get(draggedId)?.el;
      if (!src || src === card) return;
      const all = [...deck.children];
      if (all.indexOf(src) < all.indexOf(card)) deck.insertBefore(src, card.nextElementSibling);
      else deck.insertBefore(src, card);
    });

    deck.append(card);
    cardEls.set(id, { el: card, body, minBtn, maxBtn });
  }

  function clearCustomSizes() {
    for (const rec of cardEls.values()) {
      rec.el.style.width = "";
      rec.el.style.height = "";
      rec.el.classList.remove("is-custom-size");
    }
  }

  let lastDeckWidth = 0;
  if (typeof document.defaultView?.ResizeObserver === "function") {
    new document.defaultView.ResizeObserver(() => {
      const w = Math.round(deck.clientWidth || 0);
      if (w <= 0) return;
      if (lastDeckWidth > 0 && Math.abs(w - lastDeckWidth) >= 16) {
        clearCustomSizes();
      }
      lastDeckWidth = w;
    }).observe(deck);
  }

  resetCardsBtn.addEventListener("click", ev => {
    if (!ev.isTrusted) return;
    maximizedId = null;
    minimizedSet.clear();
    closedSet.clear();
    clearCustomSizes();
    for (const [id] of cardSpecs) {
      const rec = cardEls.get(id);
      if (rec) deck.append(rec.el);
    }
    syncCardStates();
  });

  function updateLiveBar() {
    livePill.textContent = livePrefs.autoRefresh ? `● Live · ${livePrefs.intervalSec}s` : "⏸ Paused";
    livePill.classList.toggle("is-paused", !livePrefs.autoRefresh);
    pauseBtn.textContent = livePrefs.autoRefresh ? "Pause" : "Resume";
  }

  pauseBtn.addEventListener("click", ev => {
    if (!ev.isTrusted) return;
    livePrefs.autoRefresh = !livePrefs.autoRefresh;
    updateLiveBar();
    restartStatusPoll(50);
  });

  async function applyLiveLimitChange(field) {
    if (applyingLimit) return;
    applyingLimit = true;
    refreshSteppers();
    limitFeedback.textContent = "Applying live container limits…";
    const unconfirmed = "Live limit update could not be confirmed. Refresh Status before trying again.";
    try {
      const res = await runLive(7, JSON.stringify({ [field]: limitDraft[field] }), { priority: true });
      if (!alive()) return;
      if (res?.ok === true) {
        limitDraft[field] = null;
        limitFeedback.textContent = res.message || "Live resource limits updated.";
        // A sample begun before the change was acknowledged must not overwrite it.
        restartStatusPoll();
        if (res.status) acceptStatus(res.status);
        const verified = res.limits?.[field];
        if (Number.isFinite(verified) && verified > 0 && verified !== effectiveLimits[field]) {
          // A verified limit is independent of Status sampling and its metric history.
          effectiveLimits = { ...effectiveLimits, [field]: verified };
          renderWorkspaceMetrics();
        }
      } else {
        limitFeedback.textContent = res?.message || unconfirmed;
      }
    } catch {
      if (alive()) limitFeedback.textContent = unconfirmed;
    } finally {
      applyingLimit = false;
      refreshSteppers();
    }
  }

  function makeMetricCard(id, { spark, note = "", large = true } = {}) {
    const body = cardEls.get(id).body;
    const top = _liveEl(document, "div", "studio-metric-row");
    const big = _liveEl(document, "strong", large ? "studio-metric-big" : "");
    const sub = _liveEl(document, "span", large ? "studio-metric-sub" : "");
    const gauge = makeGauge(document);
    const chart = spark ? makeSparkline(document, spark) : null;
    const hint = note ? _liveEl(document, "small", "studio-metric-note", note) : null;
    top.append(big, sub);
    body.replaceChildren(top, gauge.wrap);
    if (chart) body.append(chart.svg);
    if (hint) body.append(hint);
    return { body, hint, update(value, secondary, pct, values) {
      setText(big, value);
      setText(sub, secondary);
      gauge.update(pct);
      if (chart && values) chart.update(values);
    } };
  }

  function makeLimitStepper(metric, { field, name, unit, step, format, minimum = step, maximum, scale = 1 }) {
    const ctrl = _liveEl(document, "div", "studio-stepper");
    const minus = _liveEl(document, "button", "", `− ${unit}`);
    const plus = _liveEl(document, "button", "", `+ ${unit}`);
    const value = _liveEl(document, "span", "studio-stepper-val");
    const apply = _liveEl(document, "button", "studio-apply-btn", "Apply");
    minus.type = plus.type = apply.type = "button";
    minus.setAttribute("aria-label", `Decrease ${name} limit by ${unit}`);
    plus.setAttribute("aria-label", `Increase ${name} limit by ${unit}`);
    apply.setAttribute("aria-label", `Apply ${name} limit`);
    ctrl.append(minus, value, plus, apply);
    metric.body.insertBefore(ctrl, metric.hint);

    let base = null;
    const pids = field === "pids";
    const scaled = v => Math.round(v * scale);
    const stepUnits = scaled(step);
    const inBounds = v => v >= minimum && v <= maximum;
    function nextValue(current, direction) {
      const raw = (scaled(current) + direction * stepUnits) / scale;
      const next = pids ? Math.max(minimum, Math.min(maximum, raw)) : raw;
      // Reverting a draft is allowed even if the existing limit is outside the editing range.
      if ((base - current) * direction > 0 && ((raw - base) * direction >= 0 || next === current)) return base;
      return inBounds(next) && (next - current) * direction > 0 ? next : current;
    }
    function render() {
      const staged = limitDraft[field] ?? base;
      const dirty = staged !== null && staged !== base;
      const locked = base === null || applyingLimit;
      setText(value, staged === null ? "n/a" : `${format(staged)}${dirty ? " *" : ""}`);
      minus.disabled = locked || nextValue(staged, -1) === staged;
      plus.disabled = locked || nextValue(staged, 1) === staged;
      apply.disabled = locked || !dirty || !inBounds(staged) ||
        (!pids && (scaled(staged) - scaled(base)) % stepUnits !== 0);
    }
    function stage(direction) {
      const next = nextValue(limitDraft[field] ?? base, direction);
      limitDraft[field] = next === base ? null : next;
      render();
    }
    minus.addEventListener("click", ev => { if (ev.isTrusted && !minus.disabled) stage(-1); });
    plus.addEventListener("click", ev => { if (ev.isTrusted && !plus.disabled) stage(1); });
    apply.addEventListener("click", ev => {
      if (ev.isTrusted && !apply.disabled) void applyLiveLimitChange(field);
    });
    render();
    return { render, setBase(next) {
      base = next;
      if (limitDraft[field] === base) limitDraft[field] = null;
      render();
    } };
  }

  function makeStatusValues(body, labels) {
    const list = _liveEl(document, "dl", "studio-kv");
    const fields = labels.map(label => {
      const value = _liveEl(document, "dd");
      list.append(_liveEl(document, "dt", "", label), value);
      return value;
    });
    body.append(list);
    return (values, titles = values) => {
      values.forEach((value, i) => {
        setText(fields[i], value);
        if (fields[i].title !== titles[i]) fields[i].title = titles[i];
      });
    };
  }

  let statusCards = null;
  function mountStatusCards() {
    const cpu = makeMetricCard("ws-cpu", { spark: "cpu", note: "100% = 1 core · live podman update" });
    const memory = makeMetricCard("ws-mem", { spark: "mem", note: "Preserves swap allowance · live update" });
    const limits = makeMetricCard("ws-limits", { large: false });
    const cpuLimit = makeLimitStepper(cpu, {
      field: "cpu_cores", name: "CPU", unit: "0.5", step: 0.5, maximum: 1024,
      scale: 100_000, format: v => `${v} cores`,
    });
    const memLimit = makeLimitStepper(memory, {
      field: "memory_bytes", name: "RAM", unit: "1 GiB", step: GIB, maximum: 1024 * GIB, format: fmtBytes,
    });
    const pidsLimit = makeLimitStepper(limits, {
      field: "pids", name: "PIDs", unit: "512 PIDs", step: 512, minimum: 64, maximum: 2 ** 20, format: String,
    });
    const limitValues = makeStatusValues(limits.body, ["Block reads", "Block writes", "Saved CPU", "Saved RAM", "Saved swap"]);
    const runtime = cardEls.get("ws-runtime").body;
    const state = _liveEl(document, "span");
    const pressure = _liveEl(document, "div", "studio-pressure-pills");
    runtime.replaceChildren(state);
    const runtimeValues = makeStatusValues(runtime, ["OS", "OpenCode", "oc-box", "Uptime", "Project dir", "Restarts / OOM"]);
    return {
      cpu, memory, limits, cpuLimit, memLimit, pidsLimit, limitValues, state, pressure, runtime, runtimeValues,
      hostCpu: makeMetricCard("host-cpu", { spark: "cpu" }),
      hostRam: makeMetricCard("host-ram", { spark: "mem", note: "Whole host RAM" }),
      hostFs: makeMetricCard("host-fs", { note: "OS-reported home capacity" }),
      pressureKey: null,
    };
  }

  function refreshSteppers() {
    if (!statusCards) return;
    const { cpuLimit, memLimit, pidsLimit } = statusCards;
    for (const stepper of [cpuLimit, memLimit, pidsLimit]) stepper.render();
  }

  function recordSample(history, value) {
    if (Number.isFinite(value)) {
      history.push(value);
      if (history.length > 60) history.shift();
    }
    return history;
  }

  function renderWorkspaceMetrics(sample = false) {
    const { cpu, memory, limits, cpuLimit, memLimit, pidsLimit } = statusCards;
    const m = workspaceMetrics;
    const finiteLimit = value => Number.isFinite(value) && value > 0 ? value : null;
    const baseCores = finiteLimit(effectiveLimits.cpu_cores);
    const baseMemory = finiteLimit(effectiveLimits.memory_bytes);
    const basePids = finiteLimit(effectiveLimits.pids);
    const pids = typeof m.pids === "number" ? m.pids : null;
    const wsCpuGauge = baseCores && typeof m.cpu_percent === "number" ? m.cpu_percent / baseCores : m.cpu_percent;
    const wsRamPct = baseMemory && typeof m.memory_bytes === "number" ? (m.memory_bytes / baseMemory) * 100 : m.memory_percent;

    cpu.update(fmtPct(m.cpu_percent), baseCores ? `Quota: ${baseCores} cores` : "Quota: unlimited",
      wsCpuGauge ?? 0, sample ? recordSample(hist.wsCpu, wsCpuGauge) : null);
    memory.update(fmtBytes(m.memory_bytes), baseMemory ? `/ ${fmtBytes(baseMemory)} (${fmtPct(wsRamPct)})` : "/ unlimited",
      wsRamPct ?? 0, sample ? recordSample(hist.wsRam, wsRamPct) : null);
    limits.update(`Processes: ${pids ?? "n/a"}`, basePids ? `Limit ${basePids}` : "Unlimited",
      basePids ? ((pids ?? 0) / basePids) * 100 : 0);
    cpuLimit.setBase(baseCores);
    memLimit.setBase(baseMemory);
    pidsLimit.setBase(basePids);
  }

  function acceptStatus(snap) {
    statusCards ??= mountStatusCards();
    const { limitValues, state, pressure, runtime, runtimeValues, hostCpu, hostRam, hostFs } = statusCards;
    const h = snap.host || {};
    const w = snap.workspace || {};
    const m = w.metrics || {};
    const cfg = w.configured_limits || {};
    if (typeof snap.sampled_at === "string") {
      setText(statusStamp, snap.sampled_at.replace("T", " ").replace(/\.\d+/, "").replace("+00:00", " UTC"));
    }
    workspaceMetrics = m;
    effectiveLimits = w.effective_limits || {};
    renderWorkspaceMetrics(true);
    limitValues([
      fmtBytes(m.block_read_bytes), fmtBytes(m.block_write_bytes),
      cfg.cpu_cores ? `${cfg.cpu_cores} cores` : "Default",
      cfg.memory_bytes ? fmtBytes(cfg.memory_bytes) : "Default",
      cfg.swap_bytes != null ? fmtBytes(cfg.swap_bytes) : "Default",
    ]);

    const stateClass = `studio-state-pill studio-state-${w.state === "running" ? "ok" : "warn"}`;
    if (state.className !== stateClass) state.className = stateClass;
    setText(state, `● ${(w.state || "unknown").toUpperCase()}`);
    const fullVersion = w.oc_box_version || "n/a";
    const runtimeRows = [w.os_label || w.distro || "linux", w.opencode_version || "n/a", fullVersion,
      fmtUptime(w.uptime_seconds), w.project_status || "unknown", `${w.restarts ?? 0} / ${w.oom_killed ? "Yes" : "No"}`];
    const labels = runtimeRows.slice();
    labels[2] = fullVersion.split("+")[0];
    runtimeValues(labels, runtimeRows);
    const resources = Object.entries(w.pressure?.resources || {}).map(([key, value]) => [key, value?.level || "unknown"]);
    const pressureKey = JSON.stringify(resources);
    if (pressureKey !== statusCards.pressureKey) {
      statusCards.pressureKey = pressureKey;
      pressure.replaceChildren(...resources.map(([key, level]) =>
        _liveEl(document, "span", `studio-pressure-pill studio-lvl-${level}`, `${key}: ${level}`)));
      if (resources.length) runtime.append(pressure);
      else if (pressure.parentNode === runtime) runtime.removeChild(pressure);
    }

    hostCpu.update(fmtPct(h.cpu_percent), "Whole host · 0–100%", h.cpu_percent ?? 0, recordSample(hist.hostCpu, h.cpu_percent));
    hostRam.update(fmtBytes(h.memory_bytes), `/ ${fmtBytes(h.memory_total_bytes)} (${fmtPct(h.memory_percent)})`,
      h.memory_percent ?? 0, recordSample(hist.hostRam, h.memory_percent));
    setText(hostRam.hint, h.swap_total_bytes ? `Host swap: ${fmtBytes(h.swap_bytes)} / ${fmtBytes(h.swap_total_bytes)}` : "Whole host RAM");
    hostFs.update(fmtBytes(h.home_used_bytes), `/ ${fmtBytes(h.home_total_bytes)} (${fmtPct(h.home_percent)})`, h.home_percent ?? 0);
  }

  function stopStatusPoll() {
    if (statusTimer !== null) clearTimeout(statusTimer);
    statusTimer = null;
  }

  function statusIsVisible() {
    const pane = mainEl.dataset.rightPane;
    return statusVisible && !document.hidden && (!wideLayout?.matches || (pane !== "sidebar" && pane !== "none"));
  }

  function canPollStatus() {
    return alive() && !listenerOptions?.signal?.aborted && statusIsVisible() && livePrefs.autoRefresh;
  }

  function scheduleStatusPoll(delayMs) {
    if (!canPollStatus() || statusTimer !== null || statusInFlight) return;
    statusTimer = setTimeout(async () => {
      statusTimer = null;
      if (!canPollStatus()) return;
      const epoch = statusEpoch;
      const started = performance.now();
      statusInFlight = true;
      try {
        const snap = await runLive(6, "", { wait: false });
        if (snap && statusEpoch === epoch && canPollStatus()) acceptStatus(snap);
      } catch { /* retry next tick */ }
      finally {
        statusInFlight = false;
        const interval = livePrefs.intervalSec * 1000;
        // Skip deadlines passed by a slow sample; keep only the next tick.
        const delay = interval - ((performance.now() - started) % interval);
        scheduleStatusPoll(statusEpoch === epoch ? delay : 150);
      }
    }, delayMs);
  }

  function restartStatusPoll(delayMs = 150) {
    statusEpoch += 1;
    stopStatusPoll();
    scheduleStatusPoll(delayMs);
  }

  function syncStatusVisibility() {
    const visible = statusIsVisible();
    if (statusVisibility === visible) return;
    statusVisibility = visible;
    restartStatusPoll(statusCards ? 150 : 120);
  }

  document.addEventListener("visibilitychange", syncStatusVisibility, listenerOptions);
  wideLayout?.addEventListener("change", syncStatusVisibility, listenerOptions);
  listenerOptions?.signal?.addEventListener("abort", stopStatusPoll, { once: true });

  // 2. Live TUI-Parity Settings Panel (#studio-live-settings)
  const liveSettingsMount = document.createElement("section");
  liveSettingsMount.id = "studio-live-settings";
  liveSettingsMount.setAttribute("aria-label", "Workspace settings");
  liveSettingsMount.hidden = true;
  let settingsLoaded = false;
  let settingsRequest = 0;
  let settingsHaveDrafts = () => false;
  let seenDashboard = {};
  const dashTouched = new Set(); // unsaved edits, kept across reloads so the next change retries them

  // Apply only saved values that changed, so page-only state such as Pause survives a reload.
  function applySavedDashboard(saved) {
    const changed = Object.entries(saved).filter(([key, value]) => seenDashboard[key] !== value);
    seenDashboard = { ...seenDashboard, ...saved };
    applyDashboardPrefs(Object.fromEntries(changed));
  }

  function renderLiveSettings(data) {
    if (data.dashboard && typeof data.dashboard === "object") {
      applySavedDashboard(data.dashboard);
    }
    const logData = data.logging || {};
    const ceil = data.ceilings || {};
    const cfg = data.configured_limits || {};
    const grid = document.createElement("div");
    grid.className = "studio-settings-grid";

    const makeCard = titleText => {
      const sec = document.createElement("section");
      sec.className = "workspace-manager-card studio-settings-card";
      const h3 = document.createElement("h3");
      h3.textContent = titleText;
      sec.append(h3);
      return sec;
    };
    const makeCheck = (labelText, checked) => {
      const lbl = document.createElement("label");
      lbl.className = "studio-check-row";
      const inp = document.createElement("input");
      inp.type = "checkbox";
      inp.checked = Boolean(checked);
      const sp = document.createElement("span");
      sp.textContent = labelText;
      lbl.append(inp, sp);
      return [lbl, inp];
    };
    const makeSelect = (options, value) => {
      const sel = document.createElement("select");
      for (const [val, cap] of options) {
        const opt = document.createElement("option"); opt.value = val; opt.textContent = cap;
        sel.append(opt);
      }
      sel.value = value;
      return sel;
    };
    // Builds one control from the host's description of a preference or add-on.
    const makePreference = field => {
      if (field.kind === "switch" && !field.inherit) {
        const [row, input] = makeCheck(field.label, field.value);
        return { key: field.key, row, input, read: () => input.checked, show: v => { input.checked = Boolean(v); } };
      }
      const row = document.createElement("label");
      row.className = "workspace-manager-field";
      const caption = document.createElement("span");
      caption.textContent = field.label;
      let input, read, show;
      if (field.kind === "number") {
        caption.textContent = `${field.label} (${field.minimum}–${field.maximum}, or off)`;
        input = document.createElement("input"); input.type = "text";
        show = v => { input.value = String(v); };
        read = () => {
          const text = input.value.trim().toLowerCase();
          return /^\d+$/.test(text) ? Number(text) : text;
        };
      } else if (field.inherit) {
        if (typeof field.inherited === "boolean") caption.textContent = `${field.label} (install default: ${field.inherited ? "enabled" : "disabled"})`;
        input = makeSelect([["inherit", `Inherit ${field.inherit}`], ["true", "Enabled"], ["false", "Disabled"]], "inherit");
        show = v => { input.value = typeof v === "boolean" ? String(v) : "inherit"; };
        read = () => input.value === "inherit" ? null : input.value === "true";
      } else {
        input = makeSelect(field.choices || [], field.value);
        show = v => { input.value = String(v); };
        read = () => input.value;
      }
      show(field.value);
      row.append(caption, input);
      return { key: field.key, row, input, read, show };
    };
    const trackDraft = (...inputs) => {
      const state = () => JSON.stringify(inputs.map(input => [Boolean(input.checked), input.value]));
      let saved = state();
      return { state, dirty: () => state() !== saved, commit: sent => { saved = sent; } };
    };

    // Card 1: Dashboard & Chat (persisted in workspace ui-preferences.json)
    const dashCard = makeCard("Dashboard & chat (saved per workspace)");
    const [autoRefLbl, autoRefInp] = makeCheck("Auto-refresh Status cards", livePrefs.autoRefresh);
    const intLbl = document.createElement("label");
    intLbl.className = "workspace-manager-field";
    const intSp = document.createElement("span"); intSp.textContent = "Status refresh interval (seconds, 1–60)";
    const intInp = document.createElement("input");
    intInp.type = "number"; intInp.min = "1"; intInp.max = "60"; intInp.value = String(livePrefs.intervalSec);
    intLbl.append(intSp, intInp);
    const themeLbl = document.createElement("label");
    themeLbl.className = "workspace-manager-field";
    const themeSp = document.createElement("span"); themeSp.textContent = "Theme";
    const themeSel = document.createElement("select");
    for (const [val, cap] of [["navy", "oc-box Navy"], ["slate", "Midnight Slate"], ["contrast", "High Contrast"]]) {
      const opt = document.createElement("option"); opt.value = val; opt.textContent = cap;
      themeSel.append(opt);
    }
    themeSel.value = livePrefs.theme;
    themeLbl.append(themeSp, themeSel);
    const [tsLbl, tsInp] = makeCheck("Show inline timestamps in chat (UTC)", livePrefs.inlineTimestamps);
    tsInp.id = "studio-pref-web-inline-timestamps";
    const [blinkLbl, blinkInp] = makeCheck("Blink background sessions when OpenCode talks", livePrefs.sessionBlink);
    blinkInp.id = "studio-pref-web-session-blink";
    const dashNotice = document.createElement("p");
    dashNotice.className = "studio-settings-note";
    dashNotice.setAttribute("role", "status");
    let dashSaving = false;
    let dashDirty = false;
    const applyDash = async name => {
      dashTouched.add(name);
      settingsRequest += 1; // a read already in flight predates this write
      const readValues = () => {
        const sec = Math.max(1, Math.min(60, Math.round(Number(intInp.value) || 2)));
        intInp.value = String(sec);
        return {
          auto_refresh: autoRefInp.checked,
          refresh_interval: sec,
          theme: themeSel.value,
          inline_timestamps: tsInp.checked,
          session_blink: blinkInp.checked,
        };
      };
      applyDashboardPrefs(readValues());
      dashDirty = true;
      dashNotice.textContent = "Saving…";
      if (dashSaving) return;
      dashSaving = true;
      try {
        while (dashDirty && alive()) {
          dashDirty = false;
          const values = readValues();
          applyDashboardPrefs(values);
          // Send only what was edited here, so an older page cannot undo changes made elsewhere.
          const edited = Object.fromEntries(Object.entries(values).filter(([key]) => dashTouched.has(key)));
          const res = await runLive(9, JSON.stringify({ section: "dashboard", values: edited }), { priority: true });
          if (!dashDirty) {
            dashNotice.textContent = res?.ok ? "Saved dashboard preferences." : (res?.message || "Save failed.");
            if (res?.ok) {
              seenDashboard = { ...seenDashboard, ...edited };
              dashTouched.clear();
            }
          }
        }
      } catch {
        dashNotice.textContent = "Applied for this session; save failed.";
      } finally {
        dashSaving = false;
      }
    };
    autoRefInp.addEventListener("change", () => { void applyDash("auto_refresh"); });
    intInp.addEventListener("change", () => { void applyDash("refresh_interval"); });
    themeSel.addEventListener("change", () => { void applyDash("theme"); });
    tsInp.addEventListener("change", () => { void applyDash("inline_timestamps"); });
    blinkInp.addEventListener("change", () => { void applyDash("session_blink"); });
    dashCard.append(autoRefLbl, intLbl, themeLbl, tsLbl, blinkLbl, dashNotice);

    // Card 2: every `oc-box preferences` and `oc-box addon` entry the host describes.
    const prefCard = makeCard("Workspace preferences (future client launches)");
    const prefFields = Array.isArray(data.preference_fields) ? data.preference_fields : [];
    const prefControls = prefFields.map(makePreference);
    prefControls.forEach((control, i) => {
      prefCard.append(control.row);
      if (prefFields[i].warning) prefCard.append(_liveEl(document, "p", "studio-settings-note", prefFields[i].warning));
    });
    let prefSaved = prefControls.map(control => control.read());
    const prefSave = document.createElement("button");
    prefSave.type = "button"; prefSave.className = "studio-apply-btn"; prefSave.textContent = "Save workspace preferences";
    const prefStatus = document.createElement("p"); prefStatus.className = "studio-settings-note"; prefStatus.setAttribute("role", "status");
    prefSave.addEventListener("click", async ev => {
      if (!ev.isTrusted) return;
      const sent = prefControls.map(control => control.read());
      const values = {};
      prefControls.forEach((control, i) => { if (sent[i] !== prefSaved[i]) values[control.key] = sent[i]; });
      if (!Object.keys(values).length) { prefStatus.textContent = "No preference changes."; return; }
      prefSave.disabled = true;
      prefStatus.textContent = "Saving…";
      settingsRequest += 1;
      try {
        const res = await runLive(9, JSON.stringify({ section: "preferences", values }), { priority: true });
        prefStatus.textContent = res?.message || "Save failed.";
        if (res?.ok) {
          const current = res.settings?.preferences || {};
          prefSaved = prefControls.map((control, i) => {
            if (control.read() !== sent[i] || !Object.hasOwn(current, control.key)) return sent[i];
            control.show(current[control.key]);
            return control.read();
          });
        }
      } catch { prefStatus.textContent = "Save failed."; }
      finally { prefSave.disabled = false; }
    });
    prefCard.append(prefSave, prefStatus);

    // Card 3: Host Logging (~/.config/oc-box/config.json)
    const logCard = makeCard("Host activity logging");
    const [useDefLbl, useDefInp] = makeCheck("Use default private log directory", !logData.directory);
    const dirLbl = document.createElement("label");
    dirLbl.className = "workspace-manager-field";
    const dirSp = document.createElement("span"); dirSp.textContent = "Private log directory";
    const dirInp = document.createElement("input");
    dirInp.type = "text"; dirInp.value = logData.directory || "";
    dirInp.placeholder = logData.effective_directory || "~/.local/state/oc-box/logs";
    dirInp.disabled = useDefInp.checked;
    useDefInp.addEventListener("change", () => { dirInp.disabled = useDefInp.checked; });
    dirLbl.append(dirSp, dirInp);
    const [jLbl, jInp] = makeCheck("Mirror activity events to systemd journald", logData.journald);
    const logSave = document.createElement("button");
    logSave.type = "button"; logSave.className = "studio-apply-btn"; logSave.textContent = "Save host logging";
    logSave.disabled = !logData.available;
    const logStatus = document.createElement("p"); logStatus.className = "studio-settings-note"; logStatus.setAttribute("role", "status");
    const logDraft = trackDraft(useDefInp, dirInp, jInp);
    logSave.addEventListener("click", async ev => {
      if (!ev.isTrusted) return;
      logSave.disabled = true;
      logStatus.textContent = "Saving…";
      const values = { directory: useDefInp.checked ? null : dirInp.value.trim(), journald: jInp.checked };
      const sent = logDraft.state();
      settingsRequest += 1;
      try {
        const res = await runLive(9, JSON.stringify({ section: "logging", values }), { priority: true });
        logStatus.textContent = res?.message || "Save failed.";
        if (res?.ok) logDraft.commit(sent);
      } catch { logStatus.textContent = "Save failed."; }
      finally { logSave.disabled = false; }
    });
    logCard.append(useDefLbl, dirLbl, jLbl, logSave, logStatus);

    // Card 4: Saved Resource Limits & Auto-Scaling Ceilings
    const limCard = makeCard("Saved limits & auto-scaling ceilings");
    const limInfo = document.createElement("p");
    limInfo.className = "studio-settings-note";
    limInfo.textContent = `Saved workspace.json limits — CPUs: ${cfg.cpu_cores ?? "default"}, Memory: ${cfg.memory_bytes ? fmtBytes(cfg.memory_bytes) : "default"}, PIDs: ${cfg.pids ?? "default"}, Swap: ${cfg.swap_bytes != null ? fmtBytes(cfg.swap_bytes) : "default"}. Stop the workspace to change saved defaults via 'oc-box reset', or adjust live limits on Status.`;
    const makeNumField = (labelText, val, step = "1") => {
      const l = document.createElement("label"); l.className = "workspace-manager-field";
      const s = document.createElement("span"); s.textContent = labelText;
      const i = document.createElement("input"); i.type = "number"; i.min = "0"; i.step = step;
      i.placeholder = "Unset"; i.value = val != null ? String(val) : "";
      l.append(s, i);
      return [l, i];
    };
    const [cCpuLbl, cCpuInp] = makeNumField("Auto-scaling CPU ceiling (cores)", ceil.cpu != null ? ceil.cpu / 1000 : null, "0.5");
    const [cMemLbl, cMemInp] = makeNumField("Auto-scaling memory ceiling (GiB)", ceil.memory != null ? Math.round((ceil.memory / GIB) * 10) / 10 : null, "1");
    const [cSwapLbl, cSwapInp] = makeNumField("Auto-scaling swap ceiling (GiB)", ceil.swap != null ? Math.round((ceil.swap / GIB) * 10) / 10 : null, "1");
    const [cPidsLbl, cPidsInp] = makeNumField("Auto-scaling PIDs ceiling", ceil.tasks ?? null, "128");
    const ceilSave = document.createElement("button");
    ceilSave.type = "button"; ceilSave.className = "studio-apply-btn"; ceilSave.textContent = "Save auto-scaling ceilings";
    ceilSave.disabled = !ceil.available;
    const ceilStatus = document.createElement("p"); ceilStatus.className = "studio-settings-note"; ceilStatus.setAttribute("role", "status");
    const ceilDraft = trackDraft(cCpuInp, cMemInp, cSwapInp, cPidsInp);
    ceilSave.addEventListener("click", async ev => {
      if (!ev.isTrusted) return;
      ceilSave.disabled = true;
      ceilStatus.textContent = "Saving…";
      const parseOpt = (inp, mult = 1) => inp.value.trim() === "" ? null : Math.round(Number(inp.value) * mult);
      const values = {
        cpu: parseOpt(cCpuInp, 1000),
        memory: parseOpt(cMemInp, GIB),
        swap: parseOpt(cSwapInp, GIB),
        tasks: parseOpt(cPidsInp, 1),
      };
      const sent = ceilDraft.state();
      settingsRequest += 1;
      try {
        const res = await runLive(9, JSON.stringify({ section: "ceilings", values }), { priority: true });
        ceilStatus.textContent = res?.message || "Save failed.";
        if (res?.ok) ceilDraft.commit(sent);
      } catch { ceilStatus.textContent = "Save failed."; }
      finally { ceilSave.disabled = false; }
    });
    limCard.append(limInfo, cCpuLbl, cMemLbl, cSwapLbl, cPidsLbl, ceilSave, ceilStatus);

    grid.append(dashCard, prefCard, logCard, limCard);
    liveSettingsMount.replaceChildren(grid);
    settingsHaveDrafts = () => dashSaving || logDraft.dirty() || ceilDraft.dirty()
      || prefControls.some((control, i) => control.read() !== prefSaved[i]);
  }

  async function loadLiveSettings() {
    const request = ++settingsRequest;
    // A reload keeps the current controls on screen until fresh values arrive.
    if (!settingsLoaded) liveSettingsMount.replaceChildren(makeSkeleton(document, 4, "cards"));
    const showRetry = () => {
      if (!alive() || settingsLoaded || request !== settingsRequest) return;
      const box = document.createElement("div");
      box.className = "workspace-manager-card";
      const p = document.createElement("p");
      p.textContent = "Workspace settings could not be loaded.";
      const retry = document.createElement("button");
      retry.type = "button";
      retry.textContent = "Retry loading settings";
      retry.addEventListener("click", ev => { if (ev.isTrusted) void loadLiveSettings(); });
      box.append(p, retry);
      liveSettingsMount.replaceChildren(box);
    };
    try {
      const data = await runLive(8, "", { priority: true });
      if (request !== settingsRequest) return;
      if (data && alive()) {
        if (settingsLoaded && settingsHaveDrafts()) return;
        settingsLoaded = true;
        renderLiveSettings(data);
      } else {
        showRetry();
      }
    } catch {
      showRetry();
    }
  }

  async function hydrateDashboardPrefs() {
    try {
      const data = await runLive(8, "", { wait: true });
      if (data && alive() && data.dashboard) {
        applySavedDashboard(data.dashboard);
        if (!settingsLoaded) {
          settingsLoaded = true;
          renderLiveSettings(data);
        }
      }
    } catch { /* retain default dashboard prefs */ }
  }

  mainEl.insertBefore(liveStatusMount, status);
  mainEl.insertBefore(liveSettingsMount, status);

  const handlePanel = kind => {
    const isStatus = kind === "status";
    const isSettings = kind === "settings";
    statusVisible = isStatus;
    liveStatusMount.hidden = !isStatus;
    liveSettingsMount.hidden = !isSettings;
    if (isStatus) {
      updateLiveBar();
      syncCardStates();
    }
    syncStatusVisibility();
    if (isSettings && (!settingsLoaded || !settingsHaveDrafts())) {
      void loadLiveSettings();
    }
    return isStatus || isSettings;
  };
  handlePanel.hydrateDashboardPrefs = hydrateDashboardPrefs;
  handlePanel.syncVisibility = syncStatusVisibility;
  return handlePanel;
}

function fmtTokens(n) {
  if (typeof n !== "number" || !Number.isFinite(n) || n < 0) return "0";
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return String(Math.round(n));
}

export function mountSessionSidebar({ document, rail, beforeNode, alive, runLive, getSessionId, listenerOptions }) {
  const hsplit = document.createElement("div");
  hsplit.className = "studio-rail-hsplit";
  hsplit.setAttribute("role", "separator");
  hsplit.setAttribute("aria-orientation", "horizontal");
  hsplit.setAttribute("aria-label", "Resize sessions and session context");
  hsplit.title = "Drag to resize sessions list vs session sidebar (double-click to reset)";

  const sidebar = document.createElement("section");
  sidebar.id = "studio-session-sidebar";
  sidebar.setAttribute("aria-label", "Active session sidebar");

  const head = document.createElement("div");
  head.className = "studio-sidebar-head";
  const heading = document.createElement("p");
  heading.className = "studio-rail-section";
  heading.textContent = "SESSION SIDEBAR";
  const runPill = document.createElement("span");
  runPill.className = "studio-sidebar-state";
  const closeSbBtn = document.createElement("button");
  closeSbBtn.type = "button";
  closeSbBtn.className = "studio-sidebar-close";
  closeSbBtn.textContent = "×";
  closeSbBtn.title = "Close sidebar";
  closeSbBtn.setAttribute("aria-label", "Close sidebar");
  closeSbBtn.hidden = true;
  head.append(heading, runPill, closeSbBtn);

  const body = document.createElement("div");
  body.className = "studio-sidebar-body";
  body.append(makeSkeleton(document, 4, "sidebar"));
  sidebar.append(head, body);

  rail.insertBefore(hsplit, beforeNode);
  rail.insertBefore(sidebar, beforeNode);

  hsplit.addEventListener("pointerdown", ev => {
    if (!ev.isTrusted || ev.button !== 0) return;
    ev.preventDefault();
    const win = document.defaultView;
    const startY = ev.clientY;
    const startH = sidebar.getBoundingClientRect().height;
    const onMove = me => {
      if (!(me.buttons & 1)) { onUp(); return; }
      const maxH = Math.max(120, Math.round(rail.clientHeight * 0.65));
      const nextH = Math.min(maxH, Math.max(90, Math.round(startH - (me.clientY - startY))));
      rail.style.setProperty("--studio-sidebar-h", `${nextH}px`);
    };
    const onUp = () => {
      win?.removeEventListener("pointermove", onMove);
      win?.removeEventListener("pointerup", onUp);
      win?.removeEventListener("pointercancel", onUp);
      win?.removeEventListener("blur", onUp);
    };
    win?.addEventListener("pointermove", onMove);
    win?.addEventListener("pointerup", onUp);
    win?.addEventListener("pointercancel", onUp);
    win?.addEventListener("blur", onUp);
  });
  hsplit.addEventListener("dblclick", ev => {
    if (ev.isTrusted) rail.style.removeProperty("--studio-sidebar-h");
  });

  const openState = new Map();
  const sections = new Map();
  function sectionDetails(title, badgeText, openByDefault, data, render) {
    let section = sections.get(title);
    if (!section) {
      const details = _liveEl(document, "details", "studio-sb-group");
      details.open = openState.get(title) ?? openByDefault;
      details.addEventListener("toggle", () => openState.set(title, details.open));
      const summary = _liveEl(document, "summary", "", title);
      const badge = _liveEl(document, "span", "studio-sb-badge");
      const content = _liveEl(document, title === "Context" ? "dl" : "ul",
        title === "Context" ? "studio-kv studio-sb-kv" : "studio-sb-list");
      summary.append(badge);
      details.append(summary, content);
      section = { details, badge, content, key: null };
      sections.set(title, section);
    }
    setText(section.badge, badgeText);
    const key = JSON.stringify(data);
    if (key !== section.key) {
      render(section.content, data);
      section.key = key;
    }
    return section.details;
  }

  function renderSidebar(data) {
    setText(runPill, data.running ? "● Running" : "Idle");
    runPill.classList.toggle("is-running", Boolean(data.running));

    const nodes = [];
    // 1. Context (live context window usage + model + cost)
    const ctx = data.context || {};
    const tok = data.tokens || {};
    const ctxBadge = ctx.limit > 0
      ? `${fmtTokens(ctx.used || 0)} (${ctx.percent ?? 0}%)`
      : `${fmtTokens(ctx.used || tok.total || 0)} tok`;
    const rows = [
      ...(ctx.limit > 0 ? [["Window", `${fmtTokens(ctx.used || 0)} / ${fmtTokens(ctx.limit)}`]] : []),
      ...(data.model ? [["Model", data.model]] : []),
      ["Input / Out", `${fmtTokens(tok.input || 0)} / ${fmtTokens(tok.output || 0)}`],
      ...(tok.reasoning ? [["Reasoning", fmtTokens(tok.reasoning)]] : []),
      ["Cost", `$${Number(data.cost || 0).toFixed(4)}`],
    ];
    nodes.push(sectionDetails("Context", ctxBadge, true, rows, (list, values) => {
      list.replaceChildren(...values.flatMap(([label, value]) =>
        [_liveEl(document, "dt", "", label), _liveEl(document, "dd", "", value)]));
    }));

    // 2. Todos (always show open when present)
    const todos = Array.isArray(data.todos) ? data.todos : [];
    if (todos.length > 0) {
      const done = todos.filter(t => t.status === "completed").length;
      nodes.push(sectionDetails("Todo", `${done}/${todos.length}`, true, todos, (list, values) => {
        // The Todo projection has no stable IDs. Retain the positional rows.
        orderChildren(list, values.map((item, index) => {
          const row = list.children[index] ?? _liveEl(document, "li");
          const css = `studio-sb-todo is-${item.status}`;
          if (row.className !== css) row.className = css;
          const mark = item.status === "completed" ? "✓" : item.status === "in_progress" ? "◐" : "○";
          setText(row, `${mark} ${item.content}`);
          return row;
        }));
      }));
    }

    // 3. Modified files (diff)
    const diffs = Array.isArray(data.diff) ? data.diff : [];
    if (diffs.length > 0) {
      nodes.push(sectionDetails("Modified files", String(diffs.length), true, diffs, (list, values) => {
        list.replaceChildren(...values.map(d => {
          const li = _liveEl(document, "li", "studio-sb-diff");
          const file = _liveEl(document, "span", "studio-sb-file", d.file);
          file.title = d.file;
          const stat = _liveEl(document, "span", "studio-sb-stat");
          stat.append(_liveEl(document, "span", "is-add", `+${d.additions}`), document.createTextNode(" "),
            _liveEl(document, "span", "is-del", `-${d.deletions}`));
          li.append(file, stat);
          return li;
        }));
      }));
    }

    // 4. Jobs & Subagents (live from /api/experimental/job?sessionID=...)
    const jobs = Array.isArray(data.jobs) ? data.jobs : [];
    if (jobs.length > 0) {
      const runningCount = jobs.filter(j => j.running).length;
      const badge = runningCount > 0 ? `${runningCount} running` : String(jobs.length);
      nodes.push(sectionDetails("Jobs & Subagents", badge, runningCount > 0, jobs, (list, values) => {
        list.replaceChildren(...values.map(j => {
          const li = _liveEl(document, "li", j.running ? "is-on" : "is-off", `${j.running ? "●" : "○"} [${j.kind}] ${j.title}`);
          li.title = `${j.id} (${j.status})`;
          return li;
        }));
      }));
    }

    // 5. MCP servers (separate from Plugins, matching terminal OpenCode!)
    const mcps = Array.isArray(data.mcp) ? data.mcp : [];
    if (mcps.length > 0) {
      const connCount = mcps.filter(m => m.status === "connected").length;
      const mcpBadge = connCount === mcps.length ? String(connCount) : `${connCount}/${mcps.length}`;
      nodes.push(sectionDetails("MCP", mcpBadge, connCount > 0, mcps, (list, values) => {
        list.replaceChildren(...values.map(m => {
          const connected = m.status === "connected";
          return _liveEl(document, "li", connected ? "is-on" : "is-off", `${connected ? "●" : "○"} ${m.name} · ${m.status}`);
        }));
      }));
    }

    // 6. Plugins (separate collapsed section)
    const plugins = Array.isArray(data.plugins) ? data.plugins : [];
    if (plugins.length > 0) {
      nodes.push(sectionDetails("Plugins", String(plugins.length), false, plugins, (list, values) => {
        list.replaceChildren(...values.map(p => {
          const active = p.status === "active";
          return _liveEl(document, "li", active ? "is-on" : "is-off", `${active ? "●" : "○"} ${p.id}`);
        }));
      }));
    }

    // 7. oc-box Features
    const feats = Array.isArray(data.features) ? data.features : [];
    if (feats.length > 0) {
      const onCount = feats.filter(f => f.enabled).length;
      nodes.push(sectionDetails("oc-box Features", `${onCount}/${feats.length}`, false, feats, (list, values) => {
        list.replaceChildren(...values.map(f =>
          _liveEl(document, "li", f.enabled ? "is-on" : "is-off", `${f.enabled ? "●" : "○"} ${f.label}`)));
      }));
    }

    orderChildren(body, nodes);
  }

  let sbTimer = null;
  let dockedRight = false;
  let visible = false;
  let target = getSessionId();
  let scope = 0;
  let request = 0;
  let applied = 0;

  const isVisible = () => alive() && !document.hidden && !listenerOptions?.signal?.aborted && (dockedRight || !rail.hidden);

  async function refresh({ wait = false } = {}) {
    const sid = getSessionId();
    if (!isVisible() || sid !== target || !sid || sid === NEW_CHAT_DRAFT_ID) return;
    const generation = scope;
    const seq = ++request;
    try {
      const data = await runLive(10, "", { wait });
      if (data?.session_id !== sid || getSessionId() !== sid || !isVisible() || generation !== scope || seq <= applied) return;
      applied = seq;
      renderSidebar(data);
    } catch { /* retry on next tick */ }
  }

  function stopSidebarPoll() {
    if (sbTimer !== null) clearTimeout(sbTimer);
    sbTimer = null;
  }

  function scheduleSidebar(delayMs = 3500) {
    if (!isVisible() || sbTimer !== null) return;
    sbTimer = setTimeout(async () => {
      sbTimer = null;
      await refresh({ wait: false });
      scheduleSidebar();
    }, delayMs);
  }

  function syncVisibility() {
    const next = isVisible();
    if (next === visible) return;
    visible = next;
    scope += 1;
    if (visible) scheduleSidebar(300);
    else stopSidebarPoll();
  }

  function setSelection(sid) {
    scope += 1;
    if (target === sid) return;
    target = sid;
    sections.clear();
    runPill.textContent = "";
    runPill.classList.remove("is-running");
    if (!sid || sid === NEW_CHAT_DRAFT_ID) body.replaceChildren();
    else body.replaceChildren(makeSkeleton(document, 4, "sidebar"));
  }

  function setDock(mode, mainEl, onCloseRight = null) {
    const movingRight = mode === "right" && !dockedRight;
    dockedRight = mode === "right";
    closeSbBtn.hidden = !dockedRight;
    closeSbBtn.onclick = dockedRight && onCloseRight
      ? ev => { if (ev.isTrusted) onCloseRight(); }
      : null;
    if (dockedRight) {
      hsplit.hidden = true;
      sidebar.dataset.dock = "right";
      if (sidebar.parentNode !== mainEl) mainEl.append(sidebar);
    } else {
      sidebar.dataset.dock = "rail";
      hsplit.hidden = false;
      if (sidebar.parentNode !== rail) rail.insertBefore(sidebar, beforeNode);
    }
    syncVisibility();
    if (movingRight) void refresh();
  }

  document.addEventListener("visibilitychange", syncVisibility, listenerOptions);
  listenerOptions?.signal?.addEventListener("abort", stopSidebarPoll, { once: true });
  visible = isVisible();
  scheduleSidebar(1200);
  return Object.freeze({ refresh: () => refresh({ wait: true }), setDock, setSelection, syncVisibility });
}

// =========================================================================
// Live Studio Transcript View — unclipped (128 KiB/msg), pure-DOM Markdown
// (zero innerHTML / raw HTML parsing, strict http(s)-only link allowlist)
// =========================================================================

const _MD_ESCAPABLE = new Set("\\`*_{}[]()#+-.!|~<>");
const _MD_PUNCT = /[\s([{"'.,;:!?]/u;
const _MD_WORD = /[\p{L}\p{N}]/u;

function _safeHttpUrl(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048) return null;
  if (typeof URL.canParse === "function" && !URL.canParse(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") return parsed.href;
  } catch { /* refuse unsafe or malformed URL */ }
  return null;
}

function _createBacktickIndex(src) {
  let misses = 0;
  let maxFailed = Infinity;
  let suffixRuns = null;

  function _ensureSuffix() {
    if (suffixRuns !== null) return;
    const posToSuffixMax = new Map();
    const runs = [];
    for (let i = 0; i < src.length; i++) {
      if (src[i] === "`") {
        const start = i;
        while (i < src.length && src[i] === "`") i++;
        runs.push([start, i - start]);
        i--;
      }
    }
    let maxAfter = 0;
    for (let r = runs.length - 1; r >= 0; r--) {
      posToSuffixMax.set(runs[r][0], maxAfter);
      if (runs[r][1] > maxAfter) maxAfter = runs[r][1];
    }
    suffixRuns = posToSuffixMax;
  }

  return function findTickClose(openIdx, ticks) {
    if (ticks >= maxFailed) return -1;
    if (suffixRuns !== null) {
      const avail = suffixRuns.get(openIdx) ?? 0;
      if (avail < ticks) return -1;
    }
    const end = src.indexOf("`".repeat(ticks), openIdx + ticks);
    if (end !== -1) return end;
    if (ticks < maxFailed) maxFailed = ticks;
    misses++;
    if (misses >= 2) _ensureSuffix();
    return -1;
  };
}

function _buildBracketMap(src, findTickClose) {
  const map = new Int32Array(src.length).fill(-1);
  const stack = [];
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (ch === "\\" && i + 1 < src.length) { i++; continue; }
    if (ch === "`") {
      let ticks = 1;
      while (i + ticks < src.length && src[i + ticks] === "`") ticks++;
      const end = findTickClose(i, ticks);
      if (end !== -1) { i = end + ticks - 1; continue; }
      i += ticks - 1;
      continue;
    }
    if (ch === "[") stack.push(i);
    else if (ch === "]" && stack.length > 0) {
      map[stack.pop()] = i;
    }
  }
  return map;
}

function _isSpace(ch) {
  const c = ch.charCodeAt(0);
  if (c <= 32) return c === 32 || c === 9 || c === 10 || c === 13 || c === 12 || c === 11;
  return c > 127 && /\s/u.test(ch);
}

function _buildParenIndex(src) {
  const n = src.length;
  const match = new Int32Array(n).fill(-1);
  const ws = new Int32Array(n).fill(-1);
  const nextClose = new Int32Array(n);
  const stack = [];
  for (let i = 0; i < n; i++) {
    const ch = src[i];
    if (ch === "\\" && i + 1 < n) { i++; continue; }
    if (ch === "(") {
      stack.push(i);
    } else if (ch === ")") {
      if (stack.length > 0) {
        match[stack.pop()] = i;
      }
    } else if (stack.length > 0 && _isSpace(ch)) {
      const top = stack[stack.length - 1];
      if (ws[top] === -1) ws[top] = i;
    }
  }
  let lastClose = -1;
  for (let i = n - 1; i >= 0; i--) {
    if (src[i] === ")") lastClose = i;
    nextClose[i] = lastClose;
  }
  return { match, ws, nextClose };
}

function _hasHttpUrlPrefix(src, openParenIdx) {
  let p = openParenIdx + 1;
  while (p < src.length && (src[p] === " " || src[p] === "\t")) p++;
  if (p < src.length && src[p] === "<") p++;
  const head = src.slice(p, p + 8).toLowerCase();
  return head.startsWith("https://") || head.startsWith("http://");
}

// "<target>" with an optional title, from just inside a link's parenthesis.
function _angledTarget(src, from) {
  const match = /^[ \t]*<([^<>\n]{1,2048})>(?:[ \t]+(?:"[^"\n]{0,256}"|'[^'\n]{0,256}'))?[ \t]*\)/u
    .exec(src.slice(from, from + 2400));
  return match ? { target: match[1], closeParen: from + match[0].length - 1 } : null;
}

function _findDelimClose(src, start, delim, boundary, findTickClose) {
  const len = delim.length;
  const first = delim[0];
  for (let i = start; i <= src.length - len; i++) {
    const ch = src[i];
    if (ch === "\\" && i + 1 < src.length) { i++; continue; }
    if (ch === "`") {
      let ticks = 1;
      while (i + ticks < src.length && src[i + ticks] === "`") ticks++;
      const end = findTickClose(i, ticks);
      if (end !== -1) { i = end + ticks - 1; continue; }
      i += ticks - 1;
      continue;
    }
    if (ch === first && src.startsWith(delim, i)) {
      const prev = i > 0 ? src[i - 1] : "";
      const next = i + len < src.length ? src[i + len] : "";
      if (prev && _isSpace(prev)) continue;
      if (boundary && next && _MD_WORD.test(next)) continue;
      // Avoid splitting "***" prematurely when looking for "*"
      if (delim === "*" && (next === "*" || prev === "*")) continue;
      if (delim === "_" && (next === "_" || prev === "_")) continue;
      return i;
    }
  }
  return -1;
}

const _PREVIEW_EXTS = new Set([
  ".png", ".jpg", ".jpeg", ".webp", ".gif", ".md", ".markdown", ".html", ".htm", ".pdf",
  ".txt", ".log", ".py", ".pyi", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
  ".css", ".scss", ".less", ".json", ".jsonc", ".toml", ".yaml", ".yml",
  ".sh", ".bash", ".zsh", ".fish", ".diff", ".patch", ".csv", ".tsv", ".xml", ".svg",
  ".sql", ".rs", ".go", ".c", ".h", ".cc", ".cpp", ".hpp", ".java", ".kt", ".rb", ".php",
  ".lua", ".r", ".ini", ".cfg", ".conf", ".gitignore", ".gitattributes", ".dockerignore",
  ".editorconfig", ".service", ".socket", ".timer", ".astro", ".svelte", ".vue",
  ".mdx", ".rst", ".tex", ".texi", ".nix", ".tf", ".hcl", ".proto", ".graphql", ".gql",
  ".makefile", ".mk", ".cmake", ".dockerfile",
]);
const _PREVIEW_BASENAMES = new Set([
  "dockerfile", "containerfile", "makefile", "gnumakefile", "license", "notice",
  "readme", "changelog", "procfile", "justfile", "brewfile", "cmakelists.txt",
]);
const _SENSITIVE_FILE_BASES = new Set([
  ".env", "auth.json", "vault.json", "mcp-auth.json", "credentials.json",
  "secrets.json", "secret.json", ".netrc", ".npmrc", ".pypirc", ".pgpass",
  "backup-age-key.txt", "identity.txt", ".oc-box-id",
  "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "shadow", "master.key",
]);
const _SENSITIVE_FILE_SUFS = [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".ocbox", ".age", ".secret"];
const _SENSITIVE_FILE_DIRS = new Set([".ssh", ".gnupg", ".aws", ".kube"]);

const _ROOT_BARE_FILES = new Set([
  "readme.md", "agents.md", "contributing.md", "changelog.md", "security.md",
  "license", "notice", "pyproject.toml", "setup.py", "package.json",
  "cargo.toml", "go.mod", "dockerfile", "containerfile", "makefile", "gnumakefile",
]);

export function parsePreviewableFileRef(raw, { requirePath = false, link = false } = {}) {
  if (typeof raw !== "string") return null;
  let trimmed = raw.trim();
  // Unlike a path picked out of prose, where a space ends it, a link target says
  // where it ends: it may hold spaces or be percent-encoded, as in the terminal.
  if (link) {
    try { trimmed = decodeURIComponent(trimmed); } catch {}
  }
  const refused = link ? /[<>"'`\\\p{Cc}]|(?! )\s/u : /[\s<>"'`\\]/u;
  if (!trimmed || trimmed.length > 512 || refused.test(trimmed)) return null;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/u.test(trimmed)) return null;
  let pathPart = trimmed;
  let line = null;
  const hashLine = /^(.*?)#L([1-9][0-9]{0,5})(?:-L?[0-9]+)?$/u.exec(pathPart);
  if (hashLine) {
    pathPart = hashLine[1];
    line = Number(hashLine[2]);
  } else {
    const colonLine = /^(.*?):([1-9][0-9]{0,5})(?::[1-9][0-9]{0,5})?$/u.exec(pathPart);
    if (colonLine) {
      pathPart = colonLine[1];
      line = Number(colonLine[2]);
    }
  }
  if (!pathPart || pathPart.startsWith("//") || pathPart.endsWith("/")) return null;
  const parts = pathPart.split("/").filter(Boolean);
  if (parts.length === 0 || parts.some(p => p === "..")) return null;
  const lowParts = parts.map(p => p.toLowerCase());
  for (let idx = 0; idx < lowParts.length - 1; idx++) {
    if (_SENSITIVE_FILE_DIRS.has(lowParts[idx])) return null;
  }
  if (lowParts.slice(0, -1).includes(".git") && ["config", "credentials", "netrc"].includes(lowParts.at(-1))) {
    return null;
  }
  const base = lowParts.at(-1);
  if (_SENSITIVE_FILE_BASES.has(base) || base.startsWith(".env.") ||
      base.startsWith("id_rsa.") || base.startsWith("id_dsa.") || base.startsWith("id_ed25519.") || base.startsWith("id_ecdsa.") ||
      _SENSITIVE_FILE_SUFS.some(s => base.endsWith(s))) {
    return null;
  }
  const dot = base.lastIndexOf(".");
  const ext = dot > 0 ? base.slice(dot) : (base.startsWith(".") ? base : "");
  if (!_PREVIEW_EXTS.has(ext) && !_PREVIEW_BASENAMES.has(base)) return null;
  if (requirePath && !pathPart.includes("/") && line === null && !_ROOT_BARE_FILES.has(base)) {
    return null;
  }
  return { path: pathPart, line };
}

function _makeFileLinkBtn(document, label, ref) {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "studio-file-link";
  btn.setAttribute("data-file-path", ref.path);
  if (ref.line !== null) btn.setAttribute("data-file-line", String(ref.line));
  btn.title = ref.line !== null
    ? `Preview ${ref.path} at line ${ref.line}`
    : `Preview ${ref.path}`;
  btn.textContent = label;
  return btn;
}

function _appendInline(document, parent, src, inLink = false, depth = 0) {
  if (!src) return;
  if (depth > 8) {
    parent.append(document.createTextNode(src));
    return;
  }
  const findTickClose = _createBacktickIndex(src);
  const failedDelim = new Set();
  let bracketMap = null;
  let parenIndex = null;
  let urlBreakEnd = -1;
  let urlNonPunctEnd = -1;
  let urlTokenStart = -1;

  const findClose = (start, delim, boundary) => {
    const key = boundary ? `${delim}:1` : `${delim}:0`;
    if (failedDelim.has(key)) return -1;
    const pos = _findDelimClose(src, start, delim, boundary, findTickClose);
    if (pos === -1) failedDelim.add(key);
    return pos;
  };
  const findClosingParen = openIdx => {
    if (parenIndex === null) parenIndex = _buildParenIndex(src);
    const spaceAt = parenIndex.ws[openIdx];
    if (spaceAt !== -1) return parenIndex.nextClose[spaceAt];
    return parenIndex.match[openIdx];
  };

  let buf = "";
  const flush = () => {
    if (buf) {
      parent.append(document.createTextNode(buf));
      buf = "";
    }
  };
  let i = 0;
  while (i < src.length) {
    const ch = src[i];
    // 1. Backslash escape
    if (ch === "\\" && i + 1 < src.length && _MD_ESCAPABLE.has(src[i + 1])) {
      buf += src[i + 1];
      i += 2;
      continue;
    }
    // 2. Inline code span
    if (ch === "`") {
      let ticks = 1;
      while (i + ticks < src.length && src[i + ticks] === "`") ticks++;
      const end = findTickClose(i, ticks);
      if (end !== -1) {
        flush();
        let raw = src.slice(i + ticks, end);
        if (raw.length >= 2 && raw.startsWith(" ") && raw.endsWith(" ") && raw.trim() !== "") {
          raw = raw.slice(1, -1);
        }
        const fileRef = !inLink ? parsePreviewableFileRef(raw, { requirePath: true }) : null;
        if (fileRef) {
          parent.append(_makeFileLinkBtn(document, raw, fileRef));
        } else {
          const code = document.createElement("code");
          code.className = "studio-md-code";
          code.textContent = raw;
          parent.append(code);
        }
        i = end + ticks;
        continue;
      }
      buf += src.slice(i, i + ticks);
      i += ticks;
      continue;
    }
    // 3. Markdown link [label](url) — http(s) external link OR safe workspace file preview link
    if (ch === "[" && !inLink) {
      if (bracketMap === null) bracketMap = _buildBracketMap(src, findTickClose);
      const closeBracket = bracketMap[i];
      if (closeBracket !== -1 && src[closeBracket + 1] === "(") {
        // A <target> says where it ends, so it may hold spaces and parentheses.
        const angled = _angledTarget(src, closeBracket + 2);
        const closeParen = angled ? angled.closeParen : findClosingParen(closeBracket + 1);
        if (closeParen !== -1) {
          let uStart = closeBracket + 2;
          while (uStart < closeParen && _isSpace(src[uStart])) uStart++;
          let uEnd = uStart;
          const uLimit = Math.min(closeParen, uStart + 2056);
          while (uEnd < uLimit && !_isSpace(src[uEnd])) uEnd++;
          const rawTarget = (uEnd === closeParen || _isSpace(src[uEnd]))
            ? src.slice(uStart, uEnd).replace(/^<|>$/gu, "")
            : "";
          const safe = rawTarget && _hasHttpUrlPrefix(src, closeBracket + 1)
            ? _safeHttpUrl(rawTarget)
            : null;
          if (safe) {
            const label = src.slice(i + 1, closeBracket);
            flush();
            const a = document.createElement("a");
            a.className = "studio-md-link";
            a.href = safe;
            a.target = "_blank";
            a.rel = "noopener noreferrer nofollow";
            _appendInline(document, a, label || safe, true, depth + 1);
            parent.append(a);
            i = closeParen + 1;
            continue;
          }
          const target = angled ? angled.target : rawTarget;
          const localRef = target ? parsePreviewableFileRef(target, { link: true }) : null;
          if (localRef) {
            const label = src.slice(i + 1, closeBracket) || target;
            flush();
            parent.append(_makeFileLinkBtn(document, label, localRef));
            i = closeParen + 1;
            continue;
          }
        }
      }
    }
    // 4. Bare http(s) autolink OR bare workspace file path (with /)
    if (!inLink && (i === 0 || _MD_PUNCT.test(src[i - 1])) &&
        !src.startsWith("http://", i) && !src.startsWith("https://", i) &&
        (ch === "/" || /[A-Za-z0-9._-]/u.test(ch))) {
      let j = i;
      let sawSlash = ch === "/";
      while (j < src.length && j - i < 320 && !/[\s<>"'`()[\]{}]/u.test(src[j])) {
        if (src[j] === "/") sawSlash = true;
        j++;
      }
      if (sawSlash) {
        let k = j;
        while (k > i && /[.,;!?]/u.test(src[k - 1])) k--;
        if (k > i + 2) {
          const cand = src.slice(i, k);
          const fRef = parsePreviewableFileRef(cand);
          if (fRef) {
            flush();
            parent.append(_makeFileLinkBtn(document, cand, fRef));
            i = k;
            continue;
          }
        }
      }
    }
    if (ch === "h" && !inLink && (src.startsWith("https://", i) || src.startsWith("http://", i)) &&
        (i === 0 || _MD_PUNCT.test(src[i - 1]))) {
      if (i >= urlBreakEnd) {
        urlTokenStart = i;
        let j = i;
        while (j < src.length && !/[\s<>"'`]/u.test(src[j])) j++;
        urlBreakEnd = j;
        let k = j;
        while (k > i && /[.,;:!?]/u.test(src[k - 1])) k--;
        urlNonPunctEnd = k;
      }
      let endCand = urlNonPunctEnd;
      if (endCand > i && src[endCand - 1] === ")" && (i === urlTokenStart || endCand - i <= 2100)) {
        let opens = 0, closes = 0;
        for (let k = i; k < endCand; k++) {
          if (src[k] === "(") opens++;
          else if (src[k] === ")") closes++;
        }
        while (endCand > i && src[endCand - 1] === ")" && closes > opens) {
          endCand--;
          closes--;
        }
      }
      if (endCand > i && endCand - i <= 2048) {
        const candidate = src.slice(i, endCand);
        const safe = _safeHttpUrl(candidate);
        if (safe) {
          flush();
          const a = document.createElement("a");
          a.className = "studio-md-link";
          a.href = safe;
          a.target = "_blank";
          a.rel = "noopener noreferrer nofollow";
          a.textContent = candidate;
          parent.append(a);
          i += candidate.length;
          continue;
        }
      }
    }
    // 5. Bold + Italic (***text***)
    if (ch === "*" && src.startsWith("***", i) && i + 3 < src.length && !_isSpace(src[i + 3])) {
      const end = findClose(i + 3, "***", false);
      if (end > i + 3) {
        flush();
        const strong = document.createElement("strong");
        const em = document.createElement("em");
        _appendInline(document, em, src.slice(i + 3, end), inLink, depth + 1);
        strong.append(em);
        parent.append(strong);
        i = end + 3;
        continue;
      }
    }
    // 6. Bold (**text** or boundary-guarded __text__)
    if (ch === "*" && src.startsWith("**", i) && i + 2 < src.length && !_isSpace(src[i + 2])) {
      const end = findClose(i + 2, "**", false);
      if (end > i + 2) {
        flush();
        const strong = document.createElement("strong");
        _appendInline(document, strong, src.slice(i + 2, end), inLink, depth + 1);
        parent.append(strong);
        i = end + 2;
        continue;
      }
    }
    if (ch === "_" && src.startsWith("__", i) && i + 2 < src.length && !_isSpace(src[i + 2]) &&
        (i === 0 || !_MD_WORD.test(src[i - 1]))) {
      const end = findClose(i + 2, "__", true);
      if (end > i + 2) {
        flush();
        const strong = document.createElement("strong");
        _appendInline(document, strong, src.slice(i + 2, end), inLink, depth + 1);
        parent.append(strong);
        i = end + 2;
        continue;
      }
    }
    // 7. Strikethrough (~~text~~)
    if (ch === "~" && src.startsWith("~~", i) && i + 2 < src.length && !_isSpace(src[i + 2])) {
      const end = findClose(i + 2, "~~", false);
      if (end > i + 2) {
        flush();
        const del = document.createElement("del");
        _appendInline(document, del, src.slice(i + 2, end), inLink, depth + 1);
        parent.append(del);
        i = end + 2;
        continue;
      }
    }
    // 8. Italic (*text* or boundary-guarded _text_)
    if (ch === "*" && src[i + 1] !== "*" && i + 1 < src.length && !_isSpace(src[i + 1])) {
      const end = findClose(i + 1, "*", false);
      if (end > i + 1) {
        flush();
        const em = document.createElement("em");
        _appendInline(document, em, src.slice(i + 1, end), inLink, depth + 1);
        parent.append(em);
        i = end + 1;
        continue;
      }
    }
    if (ch === "_" && src[i + 1] !== "_" && i + 1 < src.length && !_isSpace(src[i + 1]) &&
        (i === 0 || !_MD_WORD.test(src[i - 1]))) {
      const end = findClose(i + 1, "_", true);
      if (end > i + 1) {
        flush();
        const em = document.createElement("em");
        _appendInline(document, em, src.slice(i + 1, end), inLink, depth + 1);
        parent.append(em);
        i = end + 1;
        continue;
      }
    }
    buf += ch;
    i++;
  }
  flush();
}

function _splitTableRow(line) {
  let s = line.trim();
  if (s.startsWith("|")) s = s.slice(1);
  if (s.endsWith("|") && !s.endsWith("\\|")) s = s.slice(0, -1);
  const cells = [];
  let cur = "";
  let inCode = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === "\\" && i + 1 < s.length) {
      cur += s[i + 1];
      i++;
      continue;
    }
    if (ch === "`") inCode = !inCode;
    if (ch === "|" && !inCode) {
      cells.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  cells.push(cur.trim());
  return cells;
}

function _isTableDelim(line) {
  if (!line.includes("|")) return false;
  let lo = 0;
  let hi = line.length;
  while (lo < hi && _isSpace(line[lo])) lo++;
  while (hi > lo && _isSpace(line[hi - 1])) hi--;
  if (lo < hi && line[lo] === "|") lo++;
  if (hi > lo && line[hi - 1] === "|") hi--;
  if (lo >= hi) return false;
  let pos = lo;
  let count = 0;
  while (pos <= hi) {
    let sep = line.indexOf("|", pos);
    if (sep === -1 || sep > hi) sep = hi;
    let cLo = pos;
    let cHi = sep;
    while (cLo < cHi && _isSpace(line[cLo])) cLo++;
    while (cHi > cLo && _isSpace(line[cHi - 1])) cHi--;
    if (cLo < cHi && line[cLo] === ":") cLo++;
    if (cHi > cLo && line[cHi - 1] === ":") cHi--;
    if (cHi - cLo < 3) return false;
    for (let k = cLo; k < cHi; k++) {
      if (line[k] !== "-") return false;
    }
    count++;
    pos = sep + 1;
  }
  return count > 0;
}

function _stripAtxHeading(raw) {
  let end = raw.length;
  while (end > 0 && _isSpace(raw[end - 1])) end--;
  let hashStart = end;
  while (hashStart > 0 && raw[hashStart - 1] === "#") hashStart--;
  if (hashStart < end && (hashStart === 0 || _isSpace(raw[hashStart - 1]))) {
    return raw.slice(0, hashStart).trim();
  }
  return raw.slice(0, end).trim();
}

function _isHr(line) {
  return /^\s{0,3}(?:-\s*){3,}$/u.test(line) ||
    /^\s{0,3}(?:\*\s*){3,}$/u.test(line) ||
    /^\s{0,3}(?:_\s*){3,}$/u.test(line);
}

function _matchFence(line) {
  let i = 0;
  const n = line.length;
  while (i < n && i < 3 && _isSpace(line[i])) i++;
  if (i >= n) return null;
  const ch = line[i];
  if (ch !== "`" && ch !== "~") return null;
  let j = i;
  while (j < n && line[j] === ch) j++;
  if (j - i < 3) return null;
  const rest = line.slice(j);
  if (rest.includes("`")) return null;
  return [line, line.slice(i, j), rest];
}

function _isClosingFence(line, ch, minLen) {
  let i = 0;
  const n = line.length;
  while (i < n && i < 3 && _isSpace(line[i])) i++;
  let j = i;
  while (j < n && line[j] === ch) j++;
  if (j - i < minLen) return false;
  while (j < n && _isSpace(line[j])) j++;
  return j === n;
}

function _matchHeading(line) {
  return /^\s{0,3}(#{1,6})\s+(.*)$/u.exec(line);
}

function _matchListItem(line) {
  return /^(\s*)(?:([-*+])|(\d{1,6})[.)])\s+(.*)$/u.exec(line);
}

const _MD_MAX_TABLE_COLS = 64;
const _MD_MAX_TABLE_CELLS = 16384;

function _matchTableHeader(lines, idx) {
  if (idx + 1 >= lines.length || !lines[idx].includes("|") || !_isTableDelim(lines[idx + 1])) {
    return null;
  }
  const headers = _splitTableRow(lines[idx]);
  if (!headers.length || headers.length > _MD_MAX_TABLE_COLS) return null;
  const aligns = _splitTableRow(lines[idx + 1]).map(c => {
    if (c.startsWith(":") && c.endsWith(":")) return "center";
    if (c.endsWith(":")) return "right";
    return "left";
  });
  if (aligns.length !== headers.length) return null;
  return { headers, aligns };
}

function _isBlockStarter(lines, idx) {
  const line = lines[idx];
  if (!line.trim()) return true;
  if (_matchFence(line) || _matchHeading(line) || _isHr(line) || /^\s{0,3}>/u.test(line)) return true;
  if (_matchListItem(line)) return true;
  if (_matchTableHeader(lines, idx)) return true;
  return false;
}

function _renderBlocks(document, parent, lines, depth = 0) {
  if (depth > 8) {
    const p = document.createElement("p");
    p.className = "studio-md-p";
    p.textContent = lines.join("\n");
    parent.append(p);
    return;
  }
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) { i++; continue; }

    // 1. Fenced code block
    const fence = _matchFence(line);
    if (fence) {
      const marker = fence[1];
      const lang = fence[2].trim().split(/\s+/u, 1)[0];
      const codeLines = [];
      i++;
      const closeCh = marker[0];
      const closeLen = marker.length;
      while (i < lines.length && !_isClosingFence(lines[i], closeCh, closeLen)) {
        codeLines.push(lines[i]);
        i++;
      }
      if (i < lines.length) i++;
      const wrap = document.createElement("div");
      wrap.className = "studio-md-codewrap";
      if (lang) {
        const head = document.createElement("div");
        head.className = "studio-md-codehead";
        const badge = document.createElement("span");
        badge.className = "studio-md-lang";
        badge.textContent = lang;
        head.append(badge);
        wrap.append(head);
      }
      const pre = document.createElement("pre");
      pre.className = "studio-md-pre";
      const code = document.createElement("code");
      code.textContent = codeLines.join("\n");
      pre.append(code);
      wrap.append(pre);
      parent.append(wrap);
      continue;
    }

    // 2. ATX Heading (#..######)
    const heading = _matchHeading(line);
    if (heading) {
      const level = heading[1].length;
      const tag = `h${Math.min(6, level + 2)}`;
      const h = document.createElement(tag);
      h.className = `studio-md-h studio-md-h${level}`;
      const text = _stripAtxHeading(heading[2]);
      _appendInline(document, h, text);
      parent.append(h);
      i++;
      continue;
    }

    // 3. Horizontal rule
    if (_isHr(line)) {
      const hr = document.createElement("hr");
      hr.className = "studio-md-hr";
      parent.append(hr);
      i++;
      continue;
    }

    // 4. Blockquote
    if (/^\s{0,3}>/u.test(line)) {
      const qLines = [];
      while (i < lines.length && /^\s{0,3}>/u.test(lines[i])) {
        qLines.push(lines[i].replace(/^\s{0,3}>\s?/u, ""));
        i++;
      }
      const bq = document.createElement("blockquote");
      bq.className = "studio-md-quote";
      _renderBlocks(document, bq, qLines, depth + 1);
      parent.append(bq);
      continue;
    }

    // 5. GFM Pipe Table (bounded columns and total cells to prevent DOM-explosion DoS)
    const tableHeader = _matchTableHeader(lines, i);
    if (tableHeader) {
      const { headers, aligns } = tableHeader;
      const startIdx = i;
      i += 2;
      const maxRows = Math.floor(_MD_MAX_TABLE_CELLS / headers.length);
      const rows = [];
      let overflowed = false;
      while (i < lines.length && lines[i].trim() && lines[i].includes("|")) {
        if (rows.length >= maxRows) {
          overflowed = true;
        } else {
          rows.push(_splitTableRow(lines[i]));
        }
        i++;
      }
      if (overflowed) {
        const p = document.createElement("p");
        p.className = "studio-md-p";
        p.textContent = lines.slice(startIdx, i).join("\n");
        parent.append(p);
        continue;
      }
      const wrap = document.createElement("div");
      wrap.className = "studio-md-table-wrap";
      const table = document.createElement("table");
      table.className = "studio-md-table";
      const thead = document.createElement("thead");
      const htr = document.createElement("tr");
      headers.forEach((cell, idx) => {
        const th = document.createElement("th");
        if (aligns[idx] && aligns[idx] !== "left") th.style.textAlign = aligns[idx];
        _appendInline(document, th, cell);
        htr.append(th);
      });
      thead.append(htr);
      table.append(thead);
      if (rows.length) {
        const tbody = document.createElement("tbody");
        for (const r of rows) {
          const tr = document.createElement("tr");
          for (let c = 0; c < headers.length; c++) {
            const td = document.createElement("td");
            if (aligns[c] && aligns[c] !== "left") td.style.textAlign = aligns[c];
            _appendInline(document, td, r[c] ?? "");
            tr.append(td);
          }
          tbody.append(tr);
        }
        table.append(tbody);
      }
      wrap.append(table);
      parent.append(wrap);
      continue;
    }

    // 6. Ordered / Unordered Lists (with recursive nesting & indented fenced blocks)
    const firstItem = _matchListItem(line);
    if (firstItem) {
      const baseIndent = firstItem[1].length;
      const ordered = firstItem[3] !== undefined;
      const list = document.createElement(ordered ? "ol" : "ul");
      list.className = "studio-md-list";
      if (ordered && Number(firstItem[3]) !== 1) list.start = Number(firstItem[3]);
      while (i < lines.length) {
        const m = _matchListItem(lines[i]);
        if (!m || m[1].length !== baseIndent || (m[3] !== undefined) !== ordered) break;
        const headText = m[4];
        i++;
        const subLines = [];
        let openFence = null;
        while (i < lines.length) {
          const next = lines[i];
          if (openFence) {
            subLines.push(next);
            const stripped = next.slice(Math.min(next.length, baseIndent));
            if (_isClosingFence(stripped, openFence[0], openFence[1])) openFence = null;
            i++;
            continue;
          }
          if (!next.trim()) {
            // Keep blank lines only if followed by indented continuation/sub-block
            let k = i + 1;
            while (k < lines.length && !lines[k].trim()) k++;
            if (k < lines.length) {
              const indentK = /^(\s*)/u.exec(lines[k])[1].length;
              if (indentK > baseIndent) {
                subLines.push("");
                i = k;
                continue;
              }
            }
            break;
          }
          const nextIndent = /^(\s*)/u.exec(next)[1].length;
          const nextItem = _matchListItem(next);
          if (nextItem && nextIndent <= baseIndent) break;
          if (nextIndent <= baseIndent) break;
          const stripped = next.slice(Math.min(next.length, baseIndent + 2));
          const subFence = _matchFence(stripped);
          if (subFence) {
            openFence = [subFence[1][0], subFence[1].length];
          }
          subLines.push(next);
          i++;
        }
        const li = document.createElement("li");
        if (subLines.length === 0) {
          _appendInline(document, li, headText);
        } else {
          const lead = document.createElement("span");
          lead.className = "studio-md-li-lead";
          _appendInline(document, lead, headText);
          li.append(lead);
          let minIndent = Infinity;
          for (const sl of subLines) {
            if (!sl.trim()) continue;
            const n = /^(\s*)/u.exec(sl)[1].length;
            if (n < minIndent) minIndent = n;
          }
          const cut = Number.isFinite(minIndent) ? minIndent : baseIndent + 2;
          const dedented = subLines.map(sl => sl.trim() ? sl.slice(Math.min(sl.length, cut)) : "");
          _renderBlocks(document, li, dedented, depth + 1);
        }
        list.append(li);
        while (i < lines.length && !lines[i].trim()) {
          const peek = lines[i + 1];
          const pm = peek ? _matchListItem(peek) : null;
          if (pm && pm[1].length === baseIndent && (pm[3] !== undefined) === ordered) { i++; continue; }
          break;
        }
      }
      parent.append(list);
      continue;
    }

    // 7. Paragraph (join consecutive non-block lines)
    const paraLines = [];
    while (i < lines.length && !_isBlockStarter(lines, i)) {
      paraLines.push(lines[i]);
      i++;
    }
    if (paraLines.length === 0) {
      paraLines.push(lines[i]);
      i++;
    }
    const p = document.createElement("p");
    p.className = "studio-md-p";
    paraLines.forEach((pl, idx) => {
      if (idx > 0) p.append(document.createElement("br"));
      _appendInline(document, p, pl);
    });
    parent.append(p);
  }
}

export function renderMarkdown(document, text) {
  const wrap = document.createElement("div");
  wrap.className = "studio-md";
  wrap.setAttribute("dir", "auto");
  const normalized = String(text ?? "").replace(/\r\n/gu, "\n").replace(/\r/gu, "\n");
  _renderBlocks(document, wrap, normalized.split("\n"), 0);
  return wrap;
}

const _LIVE_MOUNT_ID = "workspace-studio-transcript";
const _LIVE_TITLE_ID = _LIVE_MOUNT_ID + "-title";
const _LIVE_MOUNTED = new WeakSet();
const _LIVE_SESSION_RE = /^ses[A-Za-z0-9_-]{1,125}$/u;
const _LIVE_MSG_RE = /^msg_[A-Za-z0-9_-]{1,124}$/u;
const _LIVE_EARLIER_RE = /^[A-Za-z0-9_-]{1,2048}$/u;
const _LIVE_MAX_MSGS = 3 * 24;
const _LIVE_MAX_TITLE = 256;
const _LIVE_MAX_TEXT = 128 * 1024;
const _LIVE_MAX_OUTPUT = 512 * 1024;
const _LIVE_CONTROLS = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u;
const _LIVE_ENCODER = new TextEncoder();
const _LIVE_HISTORY_CHANGED = "Conversation history changed. Showing the latest verified messages.";

function _liveDataValue(record, key) {
  const field = Object.getOwnPropertyDescriptor(record, key);
  if (!field?.enumerable || !Object.hasOwn(field, "value")) throw new TypeError();
  return field.value;
}

function _liveFields(record, keys) {
  if (!record || typeof record !== "object") throw new TypeError();
  const proto = Object.getPrototypeOf(record);
  if ((proto !== Object.prototype && proto !== null) ||
      Reflect.ownKeys(record).length !== keys.length) throw new TypeError();
  return Object.fromEntries(keys.map(key => [key, _liveDataValue(record, key)]));
}

function _liveText(value, limit, multiline = false, allowEmpty = false) {
  if (typeof value !== "string" || value.length > limit || (!allowEmpty && !value.trim()) ||
      (!multiline && !allowEmpty && value !== value.trim()) ||
      _LIVE_CONTROLS.test(multiline ? value.replace(/[\n\t]/gu, "") : value) ||
      _LIVE_ENCODER.encode(value).byteLength > limit) throw new TypeError();
}

const _LIVE_PHASES = new Set(["thinking", "tool", "responding", "retrying", "jobs"]);

function _checkedActivity(raw) {
  if (raw == null) return null;
  const act = _liveFields(raw, ["running", "phase", "label", "tools", "jobs"]);
  if (typeof act.running !== "boolean" || typeof act.phase !== "string" || !_LIVE_PHASES.has(act.phase) ||
      !Array.isArray(act.tools) || act.tools.length > 4 ||
      !Number.isSafeInteger(act.jobs) || act.jobs < 0 || act.jobs > 64) {
    throw new TypeError();
  }
  _liveText(act.label, 128, false, false);
  const tools = act.tools.map(t => {
    _liveText(t, 48, false, false);
    return t;
  });
  return { running: act.running, phase: act.phase, label: act.label, tools, jobs: act.jobs };
}

function _checkedLiveProjection(value, expectedID, earlierPage = false) {
  if (!value || typeof value !== "object") throw new TypeError();
  const hasActivity = Object.hasOwn(value, "activity");
  const hasRevert = Object.hasOwn(value, "revert");
  const hasQuestions = Object.hasOwn(value, "questions");
  const hasCursor = Object.hasOwn(value, "earlier");
  if (earlierPage && (hasActivity || hasRevert || hasQuestions)) throw new TypeError();
  const topFields = ["sessionID", "title", "hasEarlier", "messages"];
  if (hasActivity) topFields.push("activity");
  if (hasRevert) topFields.push("revert");
  if (hasQuestions) topFields.push("questions");
  if (hasCursor) topFields.push("earlier");
  const checked = _liveFields(value, topFields);
  const { sessionID, title, hasEarlier, messages } = checked;
  if (sessionID !== expectedID || typeof hasEarlier !== "boolean" ||
      !Array.isArray(messages) || Object.getPrototypeOf(messages) !== Array.prototype) {
    throw new TypeError();
  }
  if (hasCursor && (!hasEarlier || typeof checked.earlier !== "string" ||
      !_LIVE_EARLIER_RE.test(checked.earlier))) throw new TypeError();
  const { value: length } = Object.getOwnPropertyDescriptor(messages, "length");
  if (!Number.isInteger(length) || length < 0 || length > _LIVE_MAX_MSGS ||
      Reflect.ownKeys(messages).length !== length + 1) throw new TypeError();
  _liveText(title, _LIVE_MAX_TITLE);
  const seen = new Set();
  checked.messages = [];
  for (let i = 0; i < length; i++) {
    const rawRow = _liveDataValue(messages, String(i));
    if (!rawRow || typeof rawRow !== "object") throw new TypeError();
    const hasFiles = Object.hasOwn(rawRow, "files");
    const hasCreated = Object.hasOwn(rawRow, "created");
    const hasCompleted = Object.hasOwn(rawRow, "completed");
    const hasBlocks = Object.hasOwn(rawRow, "blocks");
    const rowFields = ["id", "role", "text", "truncated"];
    if (hasFiles) rowFields.push("files");
    if (hasCreated) rowFields.push("created");
    if (hasCompleted) rowFields.push("completed");
    if (hasBlocks) rowFields.push("blocks");
    const row = _liveFields(rawRow, rowFields);
    if (typeof row.id !== "string" || !_LIVE_MSG_RE.test(row.id) || seen.has(row.id) ||
        (row.role !== "user" && row.role !== "assistant") || typeof row.truncated !== "boolean") {
      throw new TypeError();
    }
    if (hasCreated && (!Number.isSafeInteger(row.created) || row.created < 0)) {
      throw new TypeError();
    }
    if (hasCompleted && (!Number.isSafeInteger(row.completed) || row.completed < 0)) {
      throw new TypeError();
    }
    let cleanFiles = null;
    if (hasFiles) {
      if (!Array.isArray(row.files) || row.files.length === 0 || row.files.length > 16) {
        throw new TypeError();
      }
      cleanFiles = row.files.map(item => {
        const f = _liveFields(item, ["name", "mime"]);
        _liveText(f.name, 128, false, false);
        _liveText(f.mime, 64, false, true);
        return f;
      });
      row.files = cleanFiles;
    }
    if (hasBlocks) {
      if (row.role !== "assistant" || row.text !== "" || !Array.isArray(row.blocks) ||
          !row.blocks.length || row.blocks.length > 32) throw new TypeError();
      row.blocks = row.blocks.map(block => {
        if (block && Object.hasOwn(block, "text")) {
          const value = _liveFields(block, ["text"]);
          _liveText(value.text, _LIVE_MAX_TEXT, true);
          return value;
        }
        const value = _liveFields(block, ["question", "answer"]);
        _liveText(value.question, 2048, true);
        _liveText(value.answer, 2048, true, true);
        return value;
      });
    } else _liveText(row.text, _LIVE_MAX_TEXT, true, Boolean(cleanFiles?.length));
    seen.add(row.id);
    checked.messages.push(row);
  }
  if (hasActivity) checked.activity = _checkedActivity(checked.activity);
  if (hasRevert) {
    const rev = _liveFields(checked.revert, ["messageID"]);
    if (typeof rev.messageID !== "string" || !_LIVE_MSG_RE.test(rev.messageID)) {
      throw new TypeError();
    }
    checked.revert = rev;
  }
  if (_LIVE_ENCODER.encode(JSON.stringify(checked)).byteLength > _LIVE_MAX_OUTPUT) throw new TypeError();
  return checked;
}

function _liveEl(document, tag, className = "", copy = "") {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (copy) node.textContent = copy;
  return node;
}

function _formatInlineTime(ms) {
  if (!Number.isSafeInteger(ms) || ms < 0) return null;
  const date = new Date(ms);
  if (Number.isNaN(date.getTime())) return null;
  const pad = v => String(v).padStart(2, "0");
  const ymd = `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())}`;
  const hms = `${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())}`;
  const label = `${ymd} ${hms} +00:00`;
  return { label, full: label, iso: date.toISOString() };
}

function _liveMessage(document, row) {
  const name = row.role === "user" ? "You" : "OpenCode";
  const entry = _liveEl(document, "article", row.role === "user" ? "message you" : "message");
  const by = _liveEl(document, "div", "by");
  const badge = _liveEl(document, "span", "avatar", name[0]);
  badge.setAttribute("aria-hidden", "true");
  by.append(badge, _liveEl(document, "strong", "", name));
  if (Number.isSafeInteger(row.created)) {
    const fmt = _formatInlineTime(row.created);
    if (fmt) {
      const timeEl = _liveEl(document, "time", "studio-msg-time", fmt.label);
      timeEl.setAttribute("datetime", fmt.iso);
      timeEl.title = fmt.full;
      by.append(timeEl);
    }
  }
  entry.append(by);
  if (row.role === "assistant") {
    let questions = null;
    for (const block of row.blocks ?? [{ text: row.text }]) {
      if (Object.hasOwn(block, "text")) {
        questions = null;
        entry.append(renderMarkdown(document, block.text));
      } else {
        if (questions === null) {
          const group = _liveEl(document, "section", "studio-answered-questions");
          group.append(_liveEl(document, "h3", "", "Questions"));
          questions = _liveEl(document, "dl");
          group.append(questions);
          entry.append(group);
        }
        questions.append(_liveEl(document, "dt", "", block.question),
          _liveEl(document, "dd", "", block.answer || "(no answer)"));
      }
    }
  } else {
    if (Array.isArray(row.files) && row.files.length > 0) {
      const tray = _liveEl(document, "div", "studio-msg-files");
      for (const f of row.files) {
        const chip = _liveEl(document, "span", "studio-msg-file-chip");
        chip.textContent = f.mime ? `${f.name} (${f.mime})` : f.name;
        tray.append(chip);
      }
      entry.append(tray);
    }
    if (row.text.trim()) {
      const body = _liveEl(document, "p", "", row.text);
      body.setAttribute("dir", "auto");
      entry.append(body);
    }
  }
  if (row.truncated) {
    entry.append(_liveEl(document, "small", "transcript-notice transcript-clipped", "Message clipped."));
  }
  const item = _liveEl(document, "li");
  item.append(entry);
  return item;
}

function _liveTranscriptSection(document) {
  const section = _liveEl(document, "section");
  section.setAttribute("aria-labelledby", _LIVE_TITLE_ID);
  const header = _liveEl(document, "header", "chat-head");
  const heading = _liveEl(document, "div");
  const title = _liveEl(document, "h2");
  title.id = _LIVE_TITLE_ID;
  title.setAttribute("dir", "auto");
  heading.append(_liveEl(document, "p", "eyebrow", "OpenCode / Live transcript"), title);
  header.append(heading);
  const body = _liveEl(document, "div", "chat-body");
  section.append(header, body);
  const earlier = _liveEl(document, "p", "transcript-notice transcript-earlier",
    "Earlier messages in this session are not shown in this recent window.");
  const paging = _liveEl(document, "div", "studio-transcript-pagination");
  const loadEarlier = _liveEl(document, "button", "", "Load earlier messages");
  loadEarlier.type = "button";
  const pageStatus = _liveEl(document, "p", "transcript-notice");
  pageStatus.setAttribute("role", "status");
  pageStatus.setAttribute("tabindex", "-1");
  paging.append(loadEarlier, pageStatus);
  const revert = _liveEl(document, "p", "transcript-notice studio-revert-banner",
    "Reverted turn staged — run /redo to restore, or send a new message to commit.");
  const empty = _liveEl(document, "p", "transcript-notice", "No text messages yet in this session.");
  const list = _liveEl(document, "ol", "transcript");
  list.setAttribute("role", "list");
  list.setAttribute("aria-label", "Conversation messages");
  return {
    section, title, body, earlier, paging, loadEarlier, pageStatus, revert, empty, list,
    rows: new Map(), liveRows: new Map(), liveCursor: null, hasEarlier: false,
    history: { cursor: null, notice: "", engaged: false, used: new Set() },
  };
}

function _liveRows(document, messages, previous, earlierPage = false) {
  return new Map(messages.map(row => {
    const { completed, ...rendered } = row;
    const key = JSON.stringify(rendered);
    const prior = previous.get(row.id);
    return [row.id, {
      key, role: row.role, created: row.created,
      settled: earlierPage || row.role === "user" || completed !== undefined,
      node: prior?.key === key ? prior.node : _liveMessage(document, row),
    }];
  }));
}

function _liveHistoryPrefix(view, next, checked) {
  if (view.revertId !== checked.revert?.messageID) return null;
  if (!view.liveRows.size && !next.size && view.liveCursor === checked.earlier &&
      view.hasEarlier === checked.hasEarlier) return view.rows;
  const nextIDs = [...next.keys()];
  if (!view.rows.has(nextIDs[0])) return null;
  const prefix = new Map();
  let overlap = 0;
  // The old transcript's suffix must be the new window's prefix, in order.
  // Only unfinished live rows can change content within that overlap.
  for (const [id, prior] of view.rows) {
    if (!overlap && id !== nextIDs[0]) {
      prefix.set(id, prior);
      continue;
    }
    if (id !== nextIDs[overlap++]) return null;
    const row = next.get(id);
    if (prior.role !== row.role || prior.created !== row.created ||
        (prior.settled && prior.key !== row.key)) return null;
  }
  if (!checked.hasEarlier && (prefix.size || view.history.cursor)) return null;
  return prefix;
}

export function createLiveTranscriptView(mount, readSelection, { readEarlier, canReadEarlier } = {}) {
  if (mount?.localName !== "div" || mount.id !== _LIVE_MOUNT_ID ||
      mount.hasChildNodes() || _LIVE_MOUNTED.has(mount) || typeof readSelection !== "function") {
    throw new TypeError("Live Studio transcript requires its own empty mount.");
  }
  _LIVE_MOUNTED.add(mount);
  const document = mount.ownerDocument;
  if (mount.dataset) mount.dataset.inlineTimestamps = "true";
  let pending = null;
  let shown = null;
  let transcriptSection = null;
  let pageRequest = null;
  let lastWheelTime = -Infinity;
  let wheelView = null;
  let wheelConsumed = false;
  let touchStart = null;
  let lastActivityKey = "";

  // Persistent flicker-free Thinking / Working indicator positioned directly
  // below #workspace-studio-transcript (above the composer) when attached to DOM.
  const thinkingBar = _liveEl(document, "div", "studio-thinking-bar");
  thinkingBar.id = "studio-thinking-bar";
  thinkingBar.setAttribute("role", "status");
  thinkingBar.setAttribute("aria-live", "polite");
  thinkingBar.hidden = true;
  const wave = _liveEl(document, "span", "studio-thinking-wave");
  wave.setAttribute("aria-hidden", "true");
  wave.append(_liveEl(document, "span"), _liveEl(document, "span"), _liveEl(document, "span"));
  const thinkLabel = _liveEl(document, "span", "studio-thinking-label");
  const thinkChips = _liveEl(document, "span", "studio-thinking-chips");
  thinkingBar.append(wave, thinkLabel, thinkChips);
  if (typeof mount.parentNode?.insertBefore === "function") {
    mount.parentNode.insertBefore(thinkingBar, mount.nextSibling ?? null);
  }

  function setActivity(rawActivity) {
    let act = null;
    if (rawActivity) {
      try { act = _checkedActivity(rawActivity); }
      catch { act = null; }
    }
    const key = act ? JSON.stringify(act) : "";
    if (key === lastActivityKey) return;
    lastActivityKey = key;
    if (!act) {
      thinkingBar.hidden = true;
      delete thinkingBar.dataset?.phase;
      thinkLabel.textContent = "";
      thinkChips.replaceChildren();
      return;
    }
    if (thinkingBar.dataset) thinkingBar.dataset.phase = act.phase;
    thinkLabel.textContent = act.label;
    const chips = [];
    for (const tool of act.tools) {
      chips.push(_liveEl(document, "span", "studio-thinking-chip", tool));
    }
    if (act.jobs > 0) {
      chips.push(_liveEl(
        document,
        "span",
        "studio-thinking-chip is-job",
        `${act.jobs} ${act.jobs === 1 ? "task" : "tasks"}`,
      ));
    }
    thinkChips.replaceChildren(...chips);
    thinkingBar.hidden = false;
  }

  function current() {
    try {
      const { sessionID, generation } = readSelection() ?? {};
      if (typeof sessionID === "string" && _LIVE_SESSION_RE.test(sessionID) &&
          Number.isSafeInteger(generation) && generation >= 0) return { sessionID, generation };
    } catch { /* ignore */ }
    return null;
  }

  function clear() {
    pending = shown = null;
    pageRequest = null;
    transcriptSection = null;
    setActivity(null);
    mount.replaceChildren();
  }

  function start(selection, keep) {
    const ticket = Object.freeze(selection);
    pending = { ticket, keep };
    return ticket;
  }

  function begin() {
    clear();
    const selection = current();
    if (selection === null) return null;
    mount.replaceChildren(makeSkeleton(document, 3, "chat"));
    return start(selection, false);
  }

  function beginRefresh() {
    const selection = current();
    if (shown === null || selection?.sessionID !== shown.sessionID ||
        selection.generation !== shown.generation) {
      clear();
      return null;
    }
    return start(selection, true);
  }

  function stillCurrent(ticket) {
    const live = current();
    return pending?.ticket === ticket && live?.sessionID === ticket.sessionID &&
      live.generation === ticket.generation;
  }

  function renderBody(view) {
    const { history, loadEarlier, pageStatus } = view;
    const loading = pageRequest?.view === view;
    const moveFocus = !history.cursor && document.activeElement === loadEarlier;
    loadEarlier.hidden = !history.cursor;
    loadEarlier.setAttribute("aria-disabled", String(loading || !canReadEarlier?.()));
    setText(pageStatus, loading ? "Loading earlier messages…" : history.notice);
    const body = [];
    if (history.cursor || history.notice) body.push(view.paging);
    if (view.hasEarlier && !history.cursor && !history.engaged) body.push(view.earlier);
    if (view.revertId) body.push(view.revert);
    body.push(view.rows.size ? view.list : view.empty);
    orderChildren(view.body, body);
    if (moveFocus && history.notice) pageStatus.focus({ preventScroll: true });
  }

  function renderRows(view) {
    let reverted = false;
    for (const [id, { node }] of view.rows) {
      if (id === view.revertId) reverted = true;
      node.firstChild.classList.toggle("is-reverted", reverted);
    }
    orderChildren(view.list, Array.from(view.rows.values(), row => row.node));
    renderBody(view);
  }

  function updateEarlier() {
    if (shown !== null) renderBody(transcriptSection);
  }

  function cancelEarlier() {
    pageRequest = null;
    updateEarlier();
  }

  function resetEarlier(view, cursor) {
    pageRequest = null;
    view.history = { cursor, notice: _LIVE_HISTORY_CHANGED, engaged: false, used: new Set() };
  }

  function invalidateEarlier() {
    const view = transcriptSection;
    if (shown === null || (!view.history.engaged && !view.history.cursor)) return;
    resetEarlier(view, null);
    view.rows = view.liveRows;
    renderRows(view);
  }

  async function loadEarlier(view) {
    const scope = shown;
    const { history } = view;
    const cursor = history.cursor;
    if (scope === null || transcriptSection !== view || pageRequest || !cursor || !canReadEarlier?.()) return;
    const currentScope = () => {
      const live = current();
      return transcriptSection === view && live?.sessionID === scope.sessionID &&
        live.generation === scope.generation;
    };
    if (!currentScope()) return;
    const request = pageRequest = { view };
    wheelConsumed = true;
    touchStart = null;
    const stillReading = () => pageRequest === request && currentScope() && canReadEarlier();
    history.engaged = true;
    renderBody(view);
    try {
      const value = await readEarlier(cursor, scope);
      if (!stillReading()) return;
      const checked = _checkedLiveProjection(value, scope.sessionID, true);
      if (checked.earlier === cursor || history.used.has(checked.earlier)) throw new TypeError();
      const additions = _liveRows(document, checked.messages, view.rows, true);
      const knownIDs = view.rows.keys();
      let overlap = false;
      for (const [id, row] of additions) {
        const prior = view.rows.get(id);
        if (prior) {
          let inOrder = false;
          for (const knownID of knownIDs) {
            if (knownID !== id) continue;
            inOrder = true;
            break;
          }
          if (!inOrder || prior.key !== row.key) {
            resetEarlier(view, view.liveCursor);
            view.rows = view.liveRows;
            renderRows(view);
            return;
          }
          overlap = true;
          additions.delete(id);
        } else if (overlap) throw new TypeError();
      }
      // Measure a surviving message before and after the prepend, including
      // changes to the status/control above it and native scroll anchoring.
      const edge = mount.getBoundingClientRect().top + mount.clientTop;
      const anchor = [...view.rows.values()].find(({ node }) => node.getBoundingClientRect().bottom > edge)?.node;
      const top = anchor?.getBoundingClientRect().top;
      history.used.add(cursor);
      history.cursor = checked.earlier;
      history.notice = "";
      if (!history.cursor) history.notice = "Beginning of the conversation.";
      else if (!additions.size) history.notice = "No visible messages in that page. More history is available.";
      pageRequest = null;
      view.rows = new Map([...additions, ...view.rows]);
      renderRows(view);
      if (anchor) {
        const delta = anchor.getBoundingClientRect().top - top;
        if (delta) mount.scrollTop += delta;
      }
    } catch {
      if (stillReading()) history.notice = "Could not load earlier messages. Try again.";
    } finally {
      if (pageRequest === request) {
        pageRequest = null;
        if (currentScope()) renderBody(view);
      }
    }
  }

  function earlierAtTop() {
    return mount.scrollTop <= 80 ? transcriptSection : null;
  }

  function nestedScroller(target) {
    for (let node = target; node && node !== mount; node = node.parentNode) {
      if (!(node.scrollHeight > node.clientHeight)) continue;
      const overflow = document.defaultView?.getComputedStyle(node).overflowY;
      if (overflow === "auto" || overflow === "scroll" || overflow === "overlay") return true;
    }
    return false;
  }

  if (typeof readEarlier === "function") {
    mount.tabIndex = 0;
    mount.setAttribute("role", "region");
    mount.setAttribute("aria-label", "Conversation transcript");

    // Wheel events can express intent while scrollTop stays at zero. Treat a
    // continuous wheel stream (including momentum) as a single gesture.
    mount.addEventListener("wheel", event => {
      if (!event.isTrusted || event.defaultPrevented || event.ctrlKey || event.shiftKey) return;
      if (event.timeStamp - lastWheelTime >= 180) {
        wheelView = transcriptSection;
        wheelConsumed = false;
      }
      lastWheelTime = event.timeStamp;
      if (pageRequest) wheelConsumed = true;
      const view = earlierAtTop();
      if (!view || view !== wheelView || wheelConsumed || event.deltaY >= 0 ||
          Math.abs(event.deltaX) >= -event.deltaY || nestedScroller(event.target)) return;
      wheelConsumed = true;
      void loadEarlier(view);
    }, { passive: true });

    mount.addEventListener("touchstart", event => {
      if (!event.isTrusted) return;
      touchStart = !event.defaultPrevented && !pageRequest && transcriptSection &&
        event.touches.length === 1 && !nestedScroller(event.target)
        ? { view: transcriptSection, point: event.touches[0] } : null;
    }, { passive: true });
    mount.addEventListener("touchend", event => {
      if (!event.isTrusted) return;
      const start = touchStart;
      touchStart = null;
      const view = earlierAtTop();
      const end = event.changedTouches[0];
      if (!view || start?.view !== view || event.defaultPrevented || event.touches.length ||
          end?.identifier !== start.point.identifier) return;
      const distance = end.clientY - start.point.clientY;
      if (distance >= 24 && distance > Math.abs(end.clientX - start.point.clientX)) void loadEarlier(view);
    }, { passive: true });
    mount.addEventListener("touchcancel", () => { touchStart = null; }, { passive: true });

    mount.addEventListener("keydown", event => {
      const view = earlierAtTop();
      if (!view || !event.isTrusted || event.defaultPrevented || event.repeat ||
          event.altKey || event.ctrlKey || event.metaKey || event.shiftKey ||
          !["Home", "PageUp", "ArrowUp"].includes(event.key) || nestedScroller(event.target)) return;
      void loadEarlier(view);
    });
  }

  function commit(ticket, value) {
    if (ticket === null || pending?.ticket !== ticket) return false;
    if (!stillCurrent(ticket)) {
      if (pending?.ticket === ticket) clear();
      return false;
    }
    const keep = pending.keep;
    let checked = null;
    try { checked = _checkedLiveProjection(value, ticket.sessionID); }
    catch { /* never display raw error or partial projection */ }
    const view = keep ? transcriptSection : _liveTranscriptSection(document);
    // Prepare changed rows detached; a stale ticket must not touch the live DOM.
    const nextRows = _liveRows(document, checked?.messages ?? [], view.rows);
    if (!stillCurrent(ticket)) {
      if (pending?.ticket === ticket) clear();
      return false;
    }
    pending = null;
    if (checked === null && keep) return false;
    shown = checked === null ? null : ticket;
    if (checked === null) {
      setText(view.title, "Conversation unavailable");
      view.body.append(_liveEl(document, "p", "transcript-notice", "Live transcript unavailable."));
    } else {
      setText(view.title, checked.title);
      const cursor = typeof readEarlier === "function" ? checked.earlier : null;
      let prefix = null;
      if (view.history.engaged) {
        prefix = _liveHistoryPrefix(view, nextRows, checked);
        if (prefix === null) resetEarlier(view, cursor);
      } else {
        view.history.cursor = cursor;
      }
      view.hasEarlier = checked.hasEarlier;
      view.liveCursor = cursor;
      view.revertId = checked.revert?.messageID;
      view.liveRows = nextRows;
      view.rows = prefix === null ? nextRows : new Map([...prefix, ...nextRows]);
      if (!keep && typeof readEarlier === "function") {
        view.loadEarlier.addEventListener("click", event => {
          if (event.isTrusted) void loadEarlier(view);
        });
      }
      renderRows(view);
    }
    transcriptSection = view;
    if (!keep) mount.replaceChildren(view.section);
    setActivity(checked?.activity ?? null);
    return checked !== null;
  }

  function showDraft({ model = null, agent = "" } = {}) {
    clear();
    const section = _liveEl(document, "section", "studio-draft-section");
    section.setAttribute("aria-labelledby", _LIVE_TITLE_ID);
    const header = _liveEl(document, "header", "chat-head");
    const heading = _liveEl(document, "div");
    const title = _liveEl(document, "h2", "", "New chat");
    title.id = _LIVE_TITLE_ID;
    heading.append(_liveEl(document, "p", "eyebrow", "OpenCode / Draft session"), title);
    header.append(heading);
    const body = _liveEl(document, "div", "chat-body studio-draft-empty");
    body.append(
      _liveEl(document, "p", "studio-draft-lead", "Start a fresh conversation in this workspace."),
      _liveEl(
        document,
        "p",
        "transcript-notice",
        "Send a message, attach files, or type / for slash commands. The session is created on your first message.",
      ),
    );
    if (agent || model) {
      const meta = _liveEl(document, "div", "studio-draft-meta");
      if (agent) meta.append(_liveEl(document, "span", "studio-sb-badge", `Agent: ${agent}`));
      if (model?.providerID && model?.id) {
        const suffix = model.variant ? `#${model.variant}` : "";
        meta.append(_liveEl(document, "span", "studio-sb-badge", `Model: ${model.providerID}/${model.id}${suffix}`));
      }
      body.append(meta);
    }
    section.append(header, body);
    mount.replaceChildren(section);
  }

  function setInlineTimestamps(enabled) {
    if (mount.dataset) mount.dataset.inlineTimestamps = enabled ? "true" : "false";
  }

  return Object.freeze({
    begin, beginRefresh, commit, clear, setActivity, showDraft, setInlineTimestamps,
    updateEarlier, cancelEarlier, invalidateEarlier,
  });
}

export function mountLiveQuestions(mount, respond) {
  const document = mount.ownerDocument;
  const panel = _liveEl(document, "section", "studio-questions");
  const heading = _liveEl(document, "h3", "", "Questions");
  heading.id = "studio-questions-heading";
  panel.setAttribute("aria-labelledby", heading.id);
  panel.hidden = true;
  const notice = _liveEl(document, "p", "studio-questions-notice");
  notice.setAttribute("role", "status");
  const cards = _liveEl(document, "div", "studio-question-cards");
  panel.append(heading, notice, cards);
  mount.parentNode.insertBefore(panel, mount);
  const displayed = new Map();
  let currentScope = null, fresh = false;

  function setFresh(available) {
    fresh = available;
    for (const card of displayed.values()) card.refresh();
  }

  function buildCard(item, scope) {
    const form = _liveEl(document, "form", "studio-question-card");
    const status = _liveEl(document, "p", "studio-questions-notice");
    status.setAttribute("role", "status");
    const inputs = item.fields.map(field => {
      const fieldset = _liveEl(document, "fieldset");
      fieldset.append(_liveEl(document, "legend", "", field.title || "Question"));
      if (field.description) fieldset.append(_liveEl(document, "p", "", field.description));
      const group = `${item.id}-${field.key}`;
      const options = field.options.map(option => {
        const label = _liveEl(document, "label", "studio-question-option");
        const input = _liveEl(document, "input");
        input.type = field.multiple ? "checkbox" : "radio";
        input.name = group;
        label.append(input, _liveEl(document, "span", "", option.label || option.value));
        if (option.description) label.append(_liveEl(document, "small", "", option.description));
        fieldset.append(label);
        return { input, value: option.value };
      });
      let custom, chooseCustom;
      if (field.custom) {
        const label = _liveEl(document, "label", "studio-question-custom");
        label.append(_liveEl(document, "span", "", "Type your own answer"));
        custom = _liveEl(document, "input");
        custom.type = "text";
        custom.maxLength = 1024;
        custom.autocomplete = "off";
        if (!field.multiple && options.length) {
          chooseCustom = _liveEl(document, "input");
          chooseCustom.type = "radio";
          chooseCustom.name = group;
          chooseCustom.setAttribute("aria-label", "Use your own answer");
          custom.addEventListener("input", () => { chooseCustom.checked = true; });
          label.prepend(chooseCustom);
        }
        label.append(custom);
        fieldset.append(label);
      }
      form.append(fieldset);
      return () => {
        const values = options.filter(option => option.input.checked).map(option => option.value);
        const typed = custom?.value.trim();
        if (typed && (!chooseCustom || chooseCustom.checked) && !values.includes(typed)) values.push(typed);
        return [field.key, field.multiple ? values : values[0]];
      };
    });
    const buttons = _liveEl(document, "div", "studio-question-actions");
    const submit = _liveEl(document, "button", "", "Submit answers");
    submit.type = "submit";
    const dismiss = _liveEl(document, "button", "", "Dismiss");
    dismiss.type = "button";
    buttons.append(submit, dismiss);
    form.append(buttons, status);
    let writing = false, unconfirmed = false;
    const current = () => fresh && !unconfirmed && !form.hidden &&
      currentScope === scope && form.isConnected;
    const refresh = () => { submit.disabled = dismiss.disabled = writing || !current(); };
    async function send(event, answer) {
      event.preventDefault();
      if (!event.isTrusted || writing || !current()) return;
      writing = true;
      refresh();
      status.textContent = "";
      const payload = { sessionID: scope.sessionID, id: item.id };
      if (answer !== undefined) payload.answer = answer;
      let outcome;
      try { outcome = await respond(scope, payload, current); }
      catch { outcome = { status: "unconfirmed" }; }
      if (currentScope !== scope || !form.isConnected) return;
      if (outcome?.status === "settled") {
        form.hidden = true;
        panel.hidden = [...displayed.values()].every(card => card.form.hidden) && !notice.textContent;
      } else if (outcome?.status === "unconfirmed") {
        unconfirmed = true;
        status.textContent = "The outcome could not be confirmed. Check this question in the OpenCode TUI.";
      } else {
        status.textContent = outcome?.status === "too-large"
          ? "The answers are too long. Shorten them or answer in the OpenCode TUI."
          : outcome?.message || "OpenCode did not accept the action. The question may already have been resolved.";
      }
      writing = false;
      refresh();
    }
    form.addEventListener("submit", event => {
      const answer = Object.fromEntries(inputs.map(read => read()).filter(([, value]) => value?.length));
      void send(event, answer);
    });
    dismiss.addEventListener("click", event => { void send(event); });
    return { form, refresh };
  }

  function clear() {
    currentScope = null;
    fresh = false;
    displayed.clear();
    cards.replaceChildren();
    notice.textContent = "";
    panel.hidden = true;
  }

  function suspend() {
    setFresh(false);
    if (!panel.hidden) notice.textContent = "Pending questions could not be refreshed. Waiting for OpenCode.";
  }

  function update(scope, questions) {
    if (scope !== currentScope) {
      clear();
      currentScope = scope;
    }
    if (!Array.isArray(questions?.items)) {
      suspend();
      return;
    }
    const ids = new Set(questions.items.map(item => item.id));
    for (const [id, card] of displayed) {
      if (ids.has(id)) continue;
      card.form.remove();
      displayed.delete(id);
    }
    for (const item of questions.items) {
      const key = JSON.stringify(item.fields);
      const previous = displayed.get(item.id);
      if (previous?.key === key) continue;
      const card = buildCard(item, scope);
      if (previous) previous.form.replaceWith(card.form);
      else cards.append(card.form);
      displayed.set(item.id, { key, ...card });
    }
    notice.textContent = questions.more ? "Some questions are available only in the OpenCode TUI." : "";
    panel.hidden = [...displayed.values()].every(card => card.form.hidden) && !questions.more;
    setFresh(true);
  }
  return { update, suspend, clear };
}

export function mountLiveQueue(mount, { respond, canWrite, canUndo, onChanged }) {
  const document = mount.ownerDocument;
  const panel = _liveEl(document, "section", "studio-queue");
  const heading = _liveEl(document, "h3");
  heading.id = "studio-queue-heading";
  panel.setAttribute("aria-labelledby", heading.id);
  const notice = _liveEl(document, "p", "studio-queue-notice");
  notice.setAttribute("role", "status");
  const availability = _liveEl(document, "p", "studio-queue-notice");
  availability.setAttribute("role", "status");
  const list = _liveEl(document, "div", "studio-queue-list");
  const recovery = _liveEl(document, "details", "studio-queue-item");
  const recoveryText = _liveEl(document, "pre", "studio-queue-recovery-text");
  recovery.append(_liveEl(document, "summary", "", "Recovery copy from unconfirmed Undo"), recoveryText);
  panel.append(heading, availability, notice, list, recovery);
  mount.parentNode.insertBefore(panel, mount);
  const rows = new Map();
  let scope = null, count = 0, fresh = false, writing = null, savedCopy = null, message = "";
  let unavailable = false, uncertain = false;

  function render() {
    const showCopy = scope !== null && savedCopy?.sessionID === scope.sessionID;
    recovery.hidden = !showCopy;
    const copy = showCopy ? savedCopy.text : "";
    if (recoveryText.textContent !== copy) recoveryText.textContent = copy;
    const title = count ? `${count} queued` : "Prompt queue";
    if (heading.textContent !== title) heading.textContent = title;
    const state = unavailable ? "Queue unavailable in Studio. Manage queued prompts in OpenCode."
      : count > rows.size ? "More queued prompts are available in OpenCode." : "";
    if (availability.textContent !== state) availability.textContent = state;
    availability.hidden = !state;
    if (notice.textContent !== message) notice.textContent = message;
    notice.hidden = !message;
    panel.hidden = !count && !showCopy && !message && !state;
    for (const row of rows.values()) {
      const available = fresh && writing === null && !uncertain && canWrite(scope);
      row.steer.disabled = row.remove.disabled = !available;
      row.undo.disabled = !available || !row.item.undoable || !canUndo(scope);
      row.undo.title = !row.item.undoable
        ? "Undo this prompt in OpenCode to preserve its full content."
        : !canUndo(scope) ? "Empty the composer before undoing a queued prompt." : "";
    }
  }

  function reset(next) {
    if (scope === next) return;
    scope = next;
    count = 0;
    fresh = false;
    unavailable = false;
    message = "";
    rows.clear();
    list.replaceChildren();
    render();
  }

  function makeRow(item) {
    const node = _liveEl(document, "details", "studio-queue-item");
    const summary = _liveEl(document, "summary", "studio-queue-preview", item.text || "Queued prompt with attachments");
    if (item.truncated) summary.textContent += "…";
    const actions = _liveEl(document, "div", "studio-queue-actions");
    const button = (label, action) => {
      const control = _liveEl(document, "button", "", label);
      control.type = "button";
      control.addEventListener("click", async event => {
        if (!event.isTrusted || control.disabled || writing !== null || !fresh ||
            !canWrite(scope) || rows.get(item.id)?.item !== item) return;
        const request = { scope, item };
        writing = request;
        message = "";
        render();
        let result;
        try { result = await respond(request.scope, item, action); }
        catch { result = { status: "unconfirmed" }; }
        if (writing !== request) return;
        writing = null;
        fresh = false;
        if (result?.status === "unconfirmed") {
          uncertain = true;
          if (action === "undo") savedCopy = { sessionID: request.scope.sessionID, text: item.text };
        }
        if (scope === request.scope && result?.status !== "settled") {
          message = result?.status === "draft-not-empty"
            ? "Empty the composer before undoing a queued prompt."
            : result?.status === "delivered"
              ? "OpenCode already delivered this prompt. Nothing was restored."
            : result?.status === "unconfirmed"
              ? "Queue action unconfirmed. Check OpenCode before trying again."
              : "OpenCode did not accept the queue action. The prompt may already have been delivered.";
        }
        render();
        onChanged();
      });
      actions.append(control);
      return control;
    };
    const steer = button("Steer", "steer");
    const remove = button("Delete", "delete");
    const undo = button("Undo to draft", "undo");
    node.append(summary, actions);
    return { item, node, steer, remove, undo };
  }

  function suspend(report = true) {
    fresh = false;
    if (report && scope) unavailable = true;
    render();
  }

  function update(nextScope, value) {
    if (writing !== null) return;
    const items = value?.items;
    if (value?.sessionID !== nextScope?.sessionID || !Array.isArray(items) || items.length > 32 ||
        !Number.isSafeInteger(value.count) || value.count < items.length ||
        !items.every(item => item && /^msg_[A-Za-z0-9_-]{1,124}$/u.test(item.id) &&
          /^[0-9a-f]{64}$/u.test(item.revision) && typeof item.text === "string" &&
          typeof item.truncated === "boolean" && typeof item.undoable === "boolean")) {
      suspend();
      return;
    }
    const keys = new Set(items.map(item => item.id));
    if (keys.size !== items.length) { suspend(); return; }
    reset(nextScope);
    for (const [id, row] of rows) {
      if (keys.has(id)) continue;
      row.node.remove();
      rows.delete(id);
    }
    for (const [index, item] of items.entries()) {
      if (rows.get(item.id)?.item.revision !== item.revision) {
        rows.get(item.id)?.node.remove();
        rows.set(item.id, makeRow(item));
      }
      const row = rows.get(item.id);
      const at = list.children[index] ?? null;
      if (row.node !== at) list.insertBefore(row.node, at);
    }
    count = value.count;
    fresh = true;
    unavailable = false;
    render();
  }

  render();
  return {
    update, suspend, reset, render, writing: () => writing !== null,
    clear: () => { writing = savedCopy = null; uncertain = false; reset(null); render(); },
  };
}

export function postBinaryWithProgress(url, body, signal, onProgress, maxReplyBytes = 512 * 1024) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(new TypeError("Aborted")); return; }
    const xhr = new XMLHttpRequest();
    const cleanup = () => {
      if (signal) signal.removeEventListener("abort", onAbort);
    };
    const onAbort = () => {
      cleanup();
      try { xhr.abort(); } catch { /* ignore */ }
      reject(new TypeError("Aborted"));
    };
    if (signal) signal.addEventListener("abort", onAbort, { once: true });
    xhr.open("POST", url, true);
    xhr.withCredentials = false;
    xhr.responseType = "arraybuffer";
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    xhr.upload.addEventListener("progress", ev => {
      if (ev.lengthComputable && ev.total > 0) {
        try { onProgress?.({ stage: "upload", loaded: ev.loaded, total: ev.total }); } catch { /* ignore */ }
      }
    });
    xhr.upload.addEventListener("load", () => {
      try { onProgress?.({ stage: "queue", loaded: body.byteLength, total: body.byteLength }); } catch { /* ignore */ }
    });
    xhr.addEventListener("load", () => {
      cleanup();
      try {
        if (xhr.status !== 200 || xhr.responseURL !== url ||
            xhr.getResponseHeader("cache-control") !== "no-store" ||
            xhr.getResponseHeader("content-type") !== "application/json" ||
            xhr.getResponseHeader("content-encoding") !== null) {
          throw new TypeError();
        }
        const sizeText = xhr.getResponseHeader("content-length");
        const size = Number(sizeText);
        if (String(size) !== sizeText || !Number.isSafeInteger(size) || size <= 0 || size > maxReplyBytes) {
          throw new TypeError();
        }
        const bytes = new Uint8Array(xhr.response);
        if (bytes.byteLength !== size) throw new TypeError();
        resolve(bytes);
      } catch {
        reject(new TypeError("Invalid upload response."));
      }
    });
    xhr.addEventListener("error", () => { cleanup(); reject(new TypeError("Upload network error.")); });
    xhr.addEventListener("abort", () => { cleanup(); reject(new TypeError("Upload aborted.")); });
    try { onProgress?.({ stage: "upload", loaded: 0, total: body.byteLength }); } catch { /* ignore */ }
    xhr.send(body);
  });
}

// =========================================================================
// Live Studio Composer — Enter to send, Shift+Enter newline, Attach/Drop/Paste
// =========================================================================

export const NEW_CHAT_DRAFT_ID = "__new__";

const _COMP_MOUNT_ID = "workspace-studio-composer";
const _COMP_MOUNTED = new WeakSet();
const _COMP_CONTROLS = /[\x00-\x08\x0b-\x1f\x7f-\x9f\p{Cs}]/u;
const _COMP_MAX_TEXT = 4096;
const _COMP_MAX_FILES = 4;
const _COMP_MAX_FILE_BYTES = 20 * 1024 * 1024;
const _COMP_MAX_TOTAL_BYTES = 25 * 1024 * 1024;
const _COMP_ALLOWED_MIME = new Set([
  "image/png", "image/jpeg", "image/gif", "image/webp",
  "application/pdf", "application/json", "application/xml",
  "application/javascript", "application/x-yaml", "application/toml",
]);
const _COMP_TEXT_EXT = new Map([
  ["md", "text/markdown"], ["txt", "text/plain"], ["log", "text/plain"], ["csv", "text/csv"],
  ["json", "application/json"], ["yaml", "application/x-yaml"], ["yml", "application/x-yaml"],
  ["toml", "application/toml"], ["xml", "application/xml"], ["html", "text/html"],
  ["css", "text/css"], ["js", "text/javascript"], ["mjs", "text/javascript"],
  ["ts", "text/plain"], ["tsx", "text/plain"], ["py", "text/x-python"], ["sh", "text/x-shellscript"],
  ["png", "image/png"], ["jpg", "image/jpeg"], ["jpeg", "image/jpeg"],
  ["gif", "image/gif"], ["webp", "image/webp"], ["pdf", "application/pdf"],
]);

function _resolveAttachMime(file) {
  const raw = String(file?.type || "").trim().toLowerCase().split(";", 1)[0];
  if (_COMP_ALLOWED_MIME.has(raw) || /^text\/[a-z0-9.+-]{1,48}$/u.test(raw)) return raw;
  const ext = String(file?.name || "").split(".").pop()?.toLowerCase() ?? "";
  return _COMP_TEXT_EXT.get(ext) ?? null;
}

function _formatBytesShort(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
}

function _compSvg(document, pathD) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("class", "icon");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(ns, "path");
  p.setAttribute("d", pathD);
  svg.append(p);
  return svg;
}

function _readFileBase64(file, onProgress = null) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onprogress = ev => {
      if (ev.lengthComputable && ev.total > 0) {
        try { onProgress?.(ev.loaded, ev.total); } catch { /* ignore */ }
      }
    };
    reader.onload = () => {
      const url = typeof reader.result === "string" ? reader.result : "";
      const comma = url.indexOf(",");
      if (comma < 0) reject(new TypeError("Invalid file encoding."));
      else resolve(url.slice(comma + 1));
    };
    reader.onerror = () => reject(new TypeError("Could not read file."));
    reader.readAsDataURL(file);
  });
}

export function createLiveComposerView(mount, readSelection, send, options = {}) {
  if (mount?.localName !== "div" || mount.id !== _COMP_MOUNT_ID ||
      mount.hasChildNodes() || _COMP_MOUNTED.has(mount) || mount.closest("form") ||
      typeof readSelection !== "function" || typeof send !== "function") {
    throw new TypeError("Live Studio composer requires its own empty mount.");
  }
  _COMP_MOUNTED.add(mount);
  const document = mount.ownerDocument;
  const noteID = _COMP_MOUNT_ID + "-note";
  const compose = document.createElement("div");
  compose.className = "compose";
  const tray = document.createElement("div");
  tray.className = "studio-attach-tray";
  tray.hidden = true;
  const uploadBar = document.createElement("div");
  uploadBar.className = "studio-upload-bar";
  uploadBar.setAttribute("role", "status");
  uploadBar.setAttribute("aria-live", "polite");
  uploadBar.hidden = true;
  const uploadMeta = document.createElement("div");
  uploadMeta.className = "studio-upload-meta";
  const uploadTrack = document.createElement("div");
  uploadTrack.className = "studio-upload-track";
  const uploadFill = document.createElement("div");
  uploadFill.className = "studio-upload-fill";
  uploadTrack.append(uploadFill);
  uploadBar.append(uploadMeta, uploadTrack);
  const foot = document.createElement("div");
  foot.className = "compose-foot studio-compose-foot";
  const fileInput = document.createElement("input");
  fileInput.type = "file";
  fileInput.multiple = true;
  fileInput.hidden = true;
  fileInput.accept = "image/png,image/jpeg,image/gif,image/webp,application/pdf,text/*,.md,.json,.py,.js,.ts,.mjs,.css,.html,.yaml,.yml,.toml,.sh,.csv,.log";
  const attachBtn = document.createElement("button");
  attachBtn.type = "button";
  attachBtn.className = "studio-attach-btn";
  attachBtn.title = "Attach images, PDFs, or text files (or drag & drop / Ctrl+V)";
  attachBtn.append(
    _compSvg(document, "M21.4 11.1 12.2 20.3a6 6 0 0 1-8.5-8.5l9.2-9.2a4 4 0 0 1 5.7 5.7l-9.2 9.2a2 2 0 1 1-2.8-2.8l8.5-8.5"),
    " Attach",
  );
  const button = document.createElement("button");
  button.className = "send";
  button.type = "button";
  const sendIcon = _compSvg(document, "M12 20V4m-6 6 6-6 6 6");
  sendIcon.setAttribute("class", "icon send-icon");
  const sendSpinner = document.createElement("span");
  sendSpinner.className = "send-spinner";
  sendSpinner.setAttribute("aria-hidden", "true");
  const sendLabel = document.createElement("span");
  sendLabel.className = "send-label";
  sendLabel.textContent = "Send";
  button.append(sendIcon, sendSpinner, sendLabel);
  foot.append(attachBtn, fileInput, button);
  const note = document.createElement("p");
  note.id = noteID;
  note.className = "composition-note";
  note.textContent = "Enter to send · Shift+Enter for newline · Attach, drop, or paste images/files (sent only on Send).";
  const status = document.createElement("p");
  status.className = "composition-note composition-status";
  status.setAttribute("role", "status");
  status.setAttribute("aria-atomic", "true");

  let editor = null;
  let draft = null;
  let pending = null;
  let restoring = null;
  let composing = false;
  let staging = false;

  function setUploadProgress(info) {
    if (!info) {
      uploadBar.hidden = true;
      uploadMeta.textContent = "";
      uploadFill.classList.remove("is-indeterminate");
      uploadFill.style.width = "0%";
      return;
    }
    uploadBar.hidden = false;
    if (info.stage === "queue") {
      uploadMeta.textContent = info.label || "Queueing attachment in OpenCode…";
      uploadFill.classList.add("is-indeterminate");
      uploadFill.style.width = "40%";
      return;
    }
    uploadFill.classList.remove("is-indeterminate");
    const total = Math.max(1, Number(info.total) || 1);
    const loaded = Math.min(total, Math.max(0, Number(info.loaded) || 0));
    const pct = Math.min(100, Math.round((loaded / total) * 100));
    uploadFill.style.width = `${pct}%`;
    uploadMeta.textContent = info.label ||
      `${info.stage === "read" ? "Reading" : "Uploading"} ${_formatBytesShort(loaded)} / ${_formatBytesShort(total)} (${pct}%)`;
  }

  function sameSel(a, b) {
    return a !== null && b !== null && a.sessionID === b.sessionID && a.generation === b.generation;
  }

  function current() {
    if (!mount.isConnected || mount.ownerDocument !== document || mount.closest("form")) return null;
    try {
      const { sessionID, generation } = readSelection() ?? {};
      if (typeof sessionID === "string" &&
          (_LIVE_SESSION_RE.test(sessionID) || sessionID === NEW_CHAT_DRAFT_ID) &&
          Number.isSafeInteger(generation) && generation >= 0) return { sessionID, generation };
    } catch { /* ignore */ }
    return null;
  }

  const _COMP_MAX_SAVED_DRAFTS = 64;
  const savedDrafts = new Map(); // sessionID -> { text, files } (memory-only; wiped on clear/pagehide)

  function saveDraftForSession(owner) {
    if (!owner || !owner.selection?.sessionID || pending === owner) return;
    const sid = owner.selection.sessionID;
    savedDrafts.delete(sid);
    if (owner.text.length > 0 || owner.files.length > 0) {
      savedDrafts.set(sid, { text: owner.text, files: owner.files.slice() });
      while (savedDrafts.size > _COMP_MAX_SAVED_DRAFTS) {
        const oldest = savedDrafts.keys().next().value;
        savedDrafts.delete(oldest);
      }
    }
  }

  function stillCurrent(owner) {
    const sel = current();
    if (draft !== owner) return false;
    if (sameSel(owner.selection, sel)) return true;
    if (sel === null) clear();
    else refresh();
    return false;
  }

  let trayOwner = null;
  let trayFiles = [];
  function renderTray() {
    if (!draft || draft.files.length === 0) {
      tray.hidden = true;
      if (trayFiles.length) tray.replaceChildren();
      trayOwner = null;
      trayFiles = [];
      return;
    }
    tray.hidden = false;
    const owner = draft;
    if (owner === trayOwner && owner.files.length === trayFiles.length &&
        owner.files.every((file, index) => file === trayFiles[index])) return;
    trayOwner = owner;
    trayFiles = owner.files.slice();
    const chips = owner.files.map((item, idx) => {
      const chip = document.createElement("span");
      chip.className = "studio-attach-chip";
      const iconPath = item.mime.startsWith("image/")
        ? "M4 5h16v14H4z M8 10a1.5 1.5 0 1 0 0-.01 M20 16l-5-5-4 4-2-2-5 5"
        : "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z M14 2v6h6";
      chip.append(_compSvg(document, iconPath));
      const label = document.createElement("span");
      label.className = "studio-attach-name";
      label.textContent = `${item.name} (${_formatBytesShort(item.size)})`;
      const rm = document.createElement("button");
      rm.type = "button";
      rm.className = "studio-attach-rm";
      rm.textContent = "×";
      rm.setAttribute("aria-label", `Remove ${item.name}`);
      rm.addEventListener("click", ev => {
        if (!ev.isTrusted || draft !== owner || pending !== null) return;
        owner.files.splice(idx, 1);
        owner.revision = {};
        revalidate(owner);
        render();
      });
      chip.append(label, rm);
      return chip;
    });
    tray.replaceChildren(...chips);
  }

  function revalidate(owner) {
    const text = owner.text;
    const tooLong = text.length > _COMP_MAX_TEXT || _LIVE_ENCODER.encode(text).byteLength > _COMP_MAX_TEXT;
    const invalid = _COMP_CONTROLS.test(text);
    const hasContent = Boolean(text.trim()) || owner.files.length > 0;
    owner.valid = !tooLong && !invalid && hasContent;
    if (tooLong) owner.notice = "Message exceeds the 4 KiB text limit.";
    else if (invalid) owner.notice = "Message contains unsupported control characters.";
  }

  function render() {
    mount.hidden = draft === null;
    const isRestoring = restoring !== null && restoring === draft;
    if (editor) editor.disabled = draft === null || isRestoring;
    const isSending = draft !== null && pending !== null && pending === draft;
    attachBtn.disabled = draft === null || isRestoring || pending !== null || staging || (draft?.files.length ?? 0) >= _COMP_MAX_FILES;
    button.disabled = options.canSend?.() === false || !draft?.valid || isRestoring || pending !== null || staging || composing ||
      (editor !== null && editor.value !== draft.text);
    button.classList.toggle("is-sending", isSending);
    button.setAttribute("aria-busy", String(isSending));
    const label = isSending ? "Sending…" : "Send";
    if (sendLabel.textContent !== label) sendLabel.textContent = label;
    renderTray();
    const copy = draft === null ? ""
      : isRestoring ? "Waiting for OpenCode to cancel the queued prompt…"
      : staging ? "Reading attachment…"
      : pending === null ? draft.notice
      : pending === draft ? (draft.notice || "Sending to native OpenCode…") : "Waiting for a previous Send to settle…";
    if (status.textContent !== copy) status.textContent = copy;
  }

  async function stageFiles(fileList) {
    const owner = draft;
    if (!owner || owner === restoring || !stillCurrent(owner) || pending !== null) return;
    const incoming = Array.from(fileList || []).filter(f => f && typeof f.size === "number");
    if (incoming.length === 0) return;
    staging = true;
    owner.notice = "";
    render();
    try {
      let total = owner.files.reduce((acc, f) => acc + f.size, 0);
      for (const file of incoming) {
        if (draft !== owner || !stillCurrent(owner)) return;
        if (owner.files.length >= _COMP_MAX_FILES) {
          owner.notice = `Up to ${_COMP_MAX_FILES} attachments per message.`;
          break;
        }
        const mime = _resolveAttachMime(file);
        if (!mime) {
          owner.notice = `Unsupported file type: ${file.name || file.type || "unknown"}.`;
          continue;
        }
        if (file.size <= 0 || file.size > _COMP_MAX_FILE_BYTES) {
          owner.notice = `${file.name || "File"} exceeds the 20 MiB per-file limit.`;
          continue;
        }
        if (total + file.size > _COMP_MAX_TOTAL_BYTES) {
          owner.notice = "Total attachments exceed the 25 MiB per-message limit.";
          break;
        }
        const b64 = await _readFileBase64(file, (loaded, tot) => {
          if (draft === owner) {
            const pct = Math.min(100, Math.round((loaded / Math.max(1, tot)) * 100));
            setUploadProgress({
              stage: "read",
              loaded,
              total: tot,
              label: `Reading ${file.name || "file"}… (${pct}%)`,
            });
          }
        });
        if (draft !== owner || !stillCurrent(owner)) return;
        const name = (file.name || (mime.startsWith("image/") ? `pasted.${mime.split("/")[1]}` : "attachment"))
          .replace(/[\\/]/gu, "_").slice(0, 120);
        owner.files.push({ name, mime, size: file.size, data: b64 });
        total += file.size;
        owner.revision = {};
      }
      if (draft === owner) revalidate(owner);
    } catch {
      if (draft === owner) owner.notice = "Could not read one or more selected files.";
    } finally {
      staging = false;
      setUploadProgress(null);
      render();
    }
  }

  async function triggerSend() {
    const owner = draft;
    if (options.canSend?.() === false || owner === null || owner === restoring || pending !== null || staging || composing ||
        !owner.valid || !stillCurrent(owner) || editor.value !== owner.text) return;
    const revision = owner.revision;
    const text = owner.text;
    const files = owner.files.map(({ name, mime, data }) => ({ name, mime, data }));
    const hasFiles = files.length > 0;
    const onProgress = hasFiles
      ? info => { if (pending === owner) setUploadProgress(info); }
      : null;
    const action = Object.freeze({ ...owner.selection, text, files, onProgress });
    pending = owner;
    owner.notice = "";
    if (hasFiles) {
      const totalRaw = owner.files.reduce((acc, f) => acc + f.size, 0);
      setUploadProgress({ stage: "upload", loaded: 0, total: Math.max(1, totalRaw) });
    }
    render();
    let result;
    try { result = await send(action); }
    catch { result = "unconfirmed"; }
    pending = null;
    setUploadProgress(null);
    const visible = draft;
    if (visible !== null && !stillCurrent(visible)) return;
    if (visible === owner) {
      const code = typeof result === "string" ? result : result?.status;
      if (code === "queued" || code === "handled") {
        savedDrafts.delete(owner.selection.sessionID);
        if (owner.revision === revision && editor.value === text) {
          editor.value = owner.text = "";
          owner.files = [];
          owner.valid = false;
          options.onInput?.("", editor);
        }
        owner.notice = code === "handled" && typeof result === "object" && typeof result?.message === "string"
          ? result.message : "";
      } else if (code === "refused") {
        owner.notice = (typeof result === "object" && result?.message)
          || "Not sent. Native OpenCode was not asked to queue this message.";
      } else {
        owner.notice = "Send unconfirmed. Check the transcript to see whether the message was queued.";
      }
    } else {
      const code = typeof result === "string" ? result : result?.status;
      if (code === "queued" || code === "handled") {
        savedDrafts.delete(owner.selection.sessionID);
      } else if (code === "refused" && !savedDrafts.has(owner.selection.sessionID)) {
        saveDraftForSession(owner);
      }
    }
    render();
  }

  function clear() {
    savedDrafts.clear();
    restoring = null;
    draft = null;
    composing = false;
    staging = false;
    fileInput.value = "";
    if (editor !== null) editor.value = "";
    editor = document.createElement("textarea");
    editor.spellcheck = false;
    editor.setAttribute("autocomplete", "off");
    editor.setAttribute("autocorrect", "off");
    editor.setAttribute("dir", "auto");
    editor.setAttribute("aria-label", "Message");
    editor.setAttribute("aria-describedby", noteID);
    editor.placeholder = "Ask about the workspace… (Enter to send, Shift+Enter for newline, drop/paste images or files)";
    editor.addEventListener("input", ev => {
      if (!ev.isTrusted || draft === null || draft === restoring || !stillCurrent(draft)) return;
      if (!ev.isComposing) composing = false;
      const val = editor.value;
      if (val !== draft.text) draft.revision = {};
      if (val.length > _COMP_MAX_TEXT) {
        editor.value = draft.text;
        draft.notice = "Message exceeds the 4 KiB text limit.";
      } else {
        draft.text = val;
        draft.notice = "";
      }
      revalidate(draft);
      render();
      options.onInput?.(draft.text, editor);
    });
    editor.addEventListener("blur", () => {
      if (composing) {
        composing = false;
        render();
      }
    });
    editor.addEventListener("compositionstart", ev => {
      if (!ev.isTrusted || draft === null) return;
      composing = true;
      render();
    });
    editor.addEventListener("compositionend", ev => {
      if (!ev.isTrusted || draft === null) return;
      composing = false;
      render();
    });
    editor.addEventListener("keydown", ev => {
      if (!ev.isTrusted || composing || (ev.isComposing && ev.keyCode === 229)) return;
      if (options.onKeyDown?.(ev, editor) === true) return;
      const isEnter = ev.key === "Enter" || ev.key === "Return" || ev.code === "Enter" || ev.code === "NumpadEnter";
      if (!isEnter || ev.shiftKey || ev.altKey) return;
      ev.preventDefault();
      void triggerSend();
    });
    editor.addEventListener("paste", ev => {
      if (!ev.isTrusted || !ev.clipboardData) return;
      const files = [];
      for (const item of Array.from(ev.clipboardData.items || [])) {
        if (item.kind === "file") {
          const f = item.getAsFile();
          if (f) files.push(f);
        }
      }
      if (files.length === 0 && ev.clipboardData.files?.length) {
        files.push(...Array.from(ev.clipboardData.files));
      }
      if (files.length > 0) {
        ev.preventDefault();
        void stageFiles(files);
      }
    });
    compose.replaceChildren(tray, uploadBar, editor, foot);
    setUploadProgress(null);
    render();
    options.onInput?.("", editor);
  }

  attachBtn.addEventListener("click", ev => {
    if (!ev.isTrusted || draft === null || pending !== null || staging) return;
    fileInput.value = "";
    fileInput.click();
  });
  fileInput.addEventListener("change", () => {
    if (!fileInput.files?.length) return;
    const picked = Array.from(fileInput.files);
    void stageFiles(picked).finally(() => { fileInput.value = ""; });
  });
  let dragDepth = 0;
  compose.addEventListener("dragenter", ev => {
    if (!ev.isTrusted) return;
    ev.preventDefault();
    dragDepth += 1;
    compose.classList.add("is-drop-active");
  });
  compose.addEventListener("dragover", ev => {
    if (!ev.isTrusted) return;
    ev.preventDefault();
  });
  compose.addEventListener("dragleave", ev => {
    if (!ev.isTrusted) return;
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) compose.classList.remove("is-drop-active");
  });
  compose.addEventListener("drop", ev => {
    if (!ev.isTrusted) return;
    ev.preventDefault();
    dragDepth = 0;
    compose.classList.remove("is-drop-active");
    if (ev.dataTransfer?.files?.length) void stageFiles(ev.dataTransfer.files);
  });
  button.addEventListener("click", ev => {
    if (!ev.isTrusted) return;
    void triggerSend();
  });

  function refresh() {
    const sel = current();
    if (draft === null && sel === null) return;
    if (sel === null) {
      clear();
      return;
    }
    if (!sameSel(draft?.selection ?? null, sel)) {
      if (draft !== null) saveDraftForSession(draft);
      composing = false;
      staging = false;
      fileInput.value = "";
      setUploadProgress(null);
      const saved = savedDrafts.get(sel.sessionID);
      const nextText = saved ? saved.text : "";
      const nextFiles = saved ? saved.files.slice() : [];
      draft = {
        selection: sel,
        text: nextText,
        files: nextFiles,
        revision: {},
        valid: false,
        notice: "",
      };
      if (editor !== null) editor.value = nextText;
      revalidate(draft);
      render();
      options.onInput?.(draft.text, editor);
    } else render();
  }

  function focus() {
    if (editor && !editor.disabled) editor.focus();
  }

  function setText(nextText, { focusEditor = true } = {}) {
    if (!draft || !editor || draft === restoring || pending !== null) return;
    const str = String(nextText ?? "");
    if (str.length > _COMP_MAX_TEXT) return;
    editor.value = str;
    draft.text = editor.value;
    draft.revision = {};
    draft.notice = "";
    revalidate(draft);
    render();
    options.onInput?.(draft.text, editor);
    if (focusEditor) {
      editor.focus();
      try { editor.setSelectionRange(str.length, str.length); } catch { /* ignore */ }
    }
  }

  function setNotice(msg) {
    if (!draft) return;
    draft.notice = String(msg ?? "");
    render();
  }

  function getText() { return draft?.text ?? ""; }
  function getFiles() { return draft ? draft.files.map(({ name, mime, data }) => ({ name, mime, data })) : []; }

  function canRestore(scope) {
    return !!draft && sameSel(draft.selection, scope) && sameSel(draft.selection, current()) &&
      pending === null && restoring === null && !composing && !staging &&
      draft.text === "" && editor?.value === "" && draft.files.length === 0;
  }

  function reserveRestore(scope, text) {
    if (!canRestore(scope) || typeof text !== "string" || !text.trim() ||
        _LIVE_ENCODER.encode(text).byteLength > _COMP_MAX_TEXT || _COMP_CONTROLS.test(text)) return null;
    const owner = draft;
    restoring = owner;
    render();
    return commit => {
      if (restoring !== owner) return false;
      restoring = null;
      if (!commit) { render(); return true; }
      if (draft !== owner && (draft?.selection.sessionID === scope.sessionID || savedDrafts.has(scope.sessionID))) {
        render();
        return false;
      }
      owner.text = text;
      owner.revision = {};
      owner.notice = "Prompt restored to the draft.";
      revalidate(owner);
      if (draft === owner) {
        editor.value = text;
        options.onInput?.(text, editor);
        render();
        focus();
      } else {
        saveDraftForSession(owner);
        render();
      }
      return true;
    };
  }

  clear();
  mount.append(compose, note, status);
  return Object.freeze({
    refresh, clear, focus, setText, setNotice, getText, getFiles, triggerSend,
    canRestore, reserveRestore, composeEl: compose,
  });
}

const _STUDIO_LAYOUT_NOTES = Object.freeze({
  studio: ["Studio.", "Sessions, chat and workspace context. Drag the dividers, or focus one and use the arrow keys."],
  focus: ["Chat focus.", "Full-width conversation without the workspace inspector."],
  manager: ["Workspace manager.", "Full-width Status, Sessions, Logs, Storage, Terminals, and Settings."],
});

export function mountLiveStudioShell({
  document, mainEl, status, tabs, chatChoice, refresh,
  alive, runLive, listenerOptions, getSessionId, switchSession,
  openNewChatDraft = null, createNewSession = null, onDashboardPrefsChange = null,
  onLayoutChange = null,
}) {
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
  let handleLivePanel = null;
  function applyLayout(mode, rightPane = null) {
    const next = Object.hasOwn(_STUDIO_LAYOUT_NOTES, mode) ? mode : "studio";
    const pane = rightPane ?? (next === "focus" ? "none" : "inspector");
    mainEl.dataset.layout = next;
    mainEl.dataset.rightPane = pane;
    mainEl.dataset.inspectorHidden = pane === "none" ? "true" : "false";
    if (next !== "manager") mainEl.dataset.railHidden = "false";
    const [lead, detail] = _STUDIO_LAYOUT_NOTES[next];
    layoutStrong.textContent = lead;
    layoutDesc.textContent = detail;
    for (const [k, btn] of layoutButtons) btn.setAttribute("aria-pressed", String(k === next));
    toggleInspector.setAttribute("aria-pressed", String(pane === "inspector"));
    toggleSidebar.setAttribute("aria-pressed", String(pane === "sidebar"));
    toggleRail.setAttribute("aria-pressed", String(mainEl.dataset.railHidden !== "true"));
    rail.hidden = mainEl.dataset.railHidden === "true" || next === "manager";
    syncRailVisibility();
    handleLivePanel?.syncVisibility();
    sessionSidebarApi?.setDock(pane === "sidebar" ? "right" : "rail", mainEl, () => applyLayout("focus", "none"));
    onLayoutChange?.(next);
  }

  for (const [key, label] of [
    ["studio", "Studio"],
    ["focus", "Chat focus"],
    ["manager", "Workspace manager"],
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

  const rail = document.createElement("aside");
  rail.id = "studio-sessions-rail";
  rail.setAttribute("aria-label", "Workspace sessions");
  rail.setAttribute("aria-busy", "true");
  rail.dataset.sessionBlink = "true";
  const railHead = document.createElement("div");
  railHead.className = "studio-rail-head";
  const railHeading = document.createElement("h2");
  railHeading.textContent = "Sessions";
  const railHeadActions = document.createElement("div");
  railHeadActions.className = "studio-rail-head-actions";
  const railLive = document.createElement("span");
  railLive.className = "studio-sidebar-state";
  railLive.textContent = "Checking tabs…";
  const newChatBtn = document.createElement("button");
  newChatBtn.type = "button";
  newChatBtn.id = "studio-rail-new-chat";
  newChatBtn.className = "studio-rail-new-btn";
  newChatBtn.textContent = "+";
  newChatBtn.title = "New chat (/new)";
  newChatBtn.setAttribute("aria-label", "New chat");
  let creatingChat = false;
  newChatBtn.addEventListener("click", async ev => {
    if (!ev.isTrusted || !alive() || creatingChat) return;
    if (mainEl.dataset.layout === "manager") applyLayout("studio");
    if (typeof createNewSession === "function") {
      creatingChat = true;
      newChatBtn.disabled = true;
      newChatBtn.textContent = "…";
      try {
        await createNewSession();
      } finally {
        creatingChat = false;
        newChatBtn.disabled = false;
        newChatBtn.textContent = "+";
      }
      return;
    }
    openNewChatDraft?.();
  });
  railHeadActions.append(railLive, newChatBtn);
  railHead.append(railHeading, railHeadActions);

  const search = document.createElement("input");
  search.type = "search";
  search.id = "studio-rail-search";
  search.placeholder = "Search sessions";
  search.setAttribute("aria-label", "Search sessions");
  search.autocomplete = "off";

  let historyOpen = false;
  let railData = { tuiTabs: [], history: [], tuiStatus: "missing", workspace: "" };
  let lastRailLayoutKey = "";
  let visualActiveId = null;
  let railVisible = !document.hidden;
  let railEpoch = 0;
  function syncRailVisibility() {
    const visible = !document.hidden && !rail.hidden;
    if (visible === railVisible) return;
    railVisible = visible;
    railEpoch += 1;
  }
  let tuiSyncHint = "";
  let sessionBlinkEnabled = true;
  // Studio open-tabs overlay (Option 2B): synced with live TUI tabs via ui-state
  // RPC when available, with immediate local open/close state in Web Studio.
  const studioAddedTabs = new Map(); // id -> cached item metadata
  const studioClosedTabs = new Set();
  let lastTuiTabSet = new Set();
  let lastNonDraftSession = null;

  // Background-only session activity / blink state (Bug 4 + persistent setting):
  // never blinks the currently open chat; only blinks non-current background sessions
  // when OpenCode talks and keeps a subtle unread dot until opened.
  let railInitialized = false;
  const prevRunning = new Map();
  const prevAssistant = new Map();
  const blinkingUntil = new Map();
  const unreadSessions = new Set();
  let blinkClearTimer = null;

  function setSessionBlink(enabled) {
    sessionBlinkEnabled = Boolean(enabled);
    if (rail.dataset) rail.dataset.sessionBlink = sessionBlinkEnabled ? "true" : "false";
    applyRowActivityClasses();
  }

  function reportTuiSync(synced) {
    if (synced === true) {
      if (tuiSyncHint) {
        tuiSyncHint = "";
        updateFooter();
      }
    } else if (synced === false) {
      tuiSyncHint = "Tab change not confirmed by the TUI. Check its tab list before restarting.";
      updateFooter();
    }
  }

  function scheduleBlinkClear() {
    if (blinkClearTimer !== null) {
      clearTimeout(blinkClearTimer);
      blinkClearTimer = null;
    }
    const now = Date.now();
    let soonest = Infinity;
    for (const [sid, until] of blinkingUntil.entries()) {
      if (until <= now) blinkingUntil.delete(sid);
      else if (until < soonest) soonest = until;
    }
    if (!Number.isFinite(soonest)) return;
    blinkClearTimer = setTimeout(() => {
      blinkClearTimer = null;
      const t = Date.now();
      for (const [sid, until] of blinkingUntil.entries()) {
        if (until <= t) blinkingUntil.delete(sid);
      }
      applyRowActivityClasses();
      scheduleBlinkClear();
    }, Math.max(120, soonest - now + 40));
  }

  function applyRowActivityClasses(overrideActiveId = null) {
    const now = Date.now();
    const activeId = overrideActiveId || visualActiveId || getSessionId();
    for (const btn of list.querySelectorAll("button.studio-rail-item")) {
      const sid = btn.dataset.sessionId;
      if (!sid) continue;
      const isCur = sid === activeId;
      btn.setAttribute("aria-current", String(isCur));
      if (sid === NEW_CHAT_DRAFT_ID) continue;
      const isRunning = prevRunning.get(sid) === true;
      const showAlerts = !isCur && sessionBlinkEnabled;
      const isBlink = showAlerts && (blinkingUntil.get(sid) ?? 0) > now;
      const isUnread = showAlerts && unreadSessions.has(sid);
      btn.classList.toggle("is-talking", showAlerts && isRunning);
      btn.classList.toggle("is-blink", isBlink);
      btn.classList.toggle("is-unread", isUnread);
      const subEl = btn.querySelector?.("small");
      if (subEl && btn.dataset.baseSubtitle) {
        setText(subEl, (showAlerts && isRunning) ? "OpenCode talking…" : btn.dataset.baseSubtitle);
      }
    }
  }

  function notifyAssistantTalked(sid) {
    if (!sid || sid === NEW_CHAT_DRAFT_ID || sid === getSessionId()) return;
    blinkingUntil.set(sid, Date.now() + 3800);
    unreadSessions.add(sid);
    applyRowActivityClasses();
    scheduleBlinkClear();
  }

  const list = document.createElement("div");
  list.className = "studio-rail-list";
  list.append(makeSkeleton(document, 5, "rail"));

  const footer = document.createElement("p");
  footer.className = "studio-rail-footer";
  footer.setAttribute("role", "status");
  footer.textContent = "Loading sessions…";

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
      const win = document.defaultView;
      if (kind === "rail") {
        const cur = parseFloat(win?.getComputedStyle(mainEl).getPropertyValue("--studio-rail")) || 260;
        mainEl.style.setProperty("--studio-rail", `${Math.min(440, Math.max(180, Math.round(cur + dir * 20)))}px`);
      } else {
        const cur = parseFloat(win?.getComputedStyle(mainEl).getPropertyValue("--studio-right")) || 38;
        mainEl.style.setProperty("--studio-right", `${Math.min(68, Math.max(22, cur - dir * 2)).toFixed(1)}%`);
      }
    });
    return div;
  };
  const leftDivider = makeDivider("studio-divider-left", "Resize sessions pane", "rail");
  const rightDivider = makeDivider("studio-divider-right", "Resize workspace inspector", "right");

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

  const convTitle = document.createElement("span");
  convTitle.id = "studio-conversation-title";
  convTitle.setAttribute("dir", "auto");
  convTitle.textContent = "";

  function computeOpenTabs() {
    const byId = new Map();
    for (const it of railData.history) byId.set(it.id, it);
    for (const it of railData.tuiTabs) byId.set(it.id, it);
    const ordered = [];
    const seen = new Set();
    for (const it of railData.tuiTabs) {
      if (studioClosedTabs.has(it.id) || seen.has(it.id)) continue;
      seen.add(it.id);
      ordered.push(it);
    }
    for (const [sid, cached] of studioAddedTabs.entries()) {
      if (studioClosedTabs.has(sid) || seen.has(sid)) continue;
      const fresh = byId.get(sid);
      if (fresh?.archived) {
        studioAddedTabs.delete(sid);
        continue;
      }
      seen.add(sid);
      ordered.push(fresh || cached);
    }
    // A verified terminal list is authoritative, even if Studio is still
    // showing a conversation from history. Only add that chat as a fallback.
    if (railData.tuiStatus === "valid") return ordered;
    const activeId = getSessionId();
    if (activeId && activeId !== NEW_CHAT_DRAFT_ID && !seen.has(activeId) && !studioClosedTabs.has(activeId)) {
      const cur = byId.get(activeId);
      if (cur && !cur.archived) {
        seen.add(activeId);
        ordered.unshift(cur);
      }
    }
    return ordered;
  }

  function closeTab(sid) {
    if (!alive()) return;
    if (sid === NEW_CHAT_DRAFT_ID) {
      const openTabs = computeOpenTabs();
      const target = (lastNonDraftSession && [...openTabs, ...railData.history].find(t => t.id === lastNonDraftSession))
        || openTabs[0]
        || railData.history[0];
      if (target) {
        if (!openTabs.some(t => t.id === target.id)) {
          markSessionOpened(target.id, target);
          void runLive(14, JSON.stringify({ action: "open_tab", sessionID: target.id }), { priority: true })
            .then(res => reportTuiSync(res?.tuiSynced === true))
            .catch(() => reportTuiSync(false));
        }
        void switchSession(target.id, target.title);
      }
      return;
    }
    const before = computeOpenTabs();
    const closedIdx = before.findIndex(t => t.id === sid);
    studioAddedTabs.delete(sid);
    studioClosedTabs.add(sid);
    railEpoch += 1;
    unreadSessions.delete(sid);
    const remaining = computeOpenTabs();
    const closingActive = sid === getSessionId();
    const next = closingActive
      ? (remaining[closedIdx] ?? remaining[closedIdx - 1] ?? remaining[0] ?? null)
      : null;
    renderRail(next ? next.id : (closingActive ? NEW_CHAT_DRAFT_ID : null));
    // FIFO-serialized with switchSession via withPriority so close_tab is never dropped.
    void runLive(14, JSON.stringify({ action: "close_tab", sessionID: sid }), { priority: true })
      .then(res => reportTuiSync(res?.tuiSynced === true))
      .catch(() => reportTuiSync(false));
    if (closingActive) {
      if (next) {
        void switchSession(next.id, next.title);
      } else if (openNewChatDraft) {
        openNewChatDraft();
      }
    }
  }

  function makeRailRow(id, { fromHistory = false, isDraft = false } = {}) {
    const row = document.createElement("div");
    row.className = "studio-rail-row";
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "studio-rail-item";
    btn.dataset.sessionId = id;
    btn.title = isDraft ? "Unsaved new chat draft" : id;
    const top = document.createElement("span");
    top.className = "studio-rail-item-top";
    const titleSpan = document.createElement("span");
    titleSpan.className = "studio-rail-title";
    titleSpan.setAttribute("dir", "auto");
    const dot = document.createElement("span");
    dot.className = "studio-rail-indicator";
    dot.setAttribute("aria-hidden", "true");
    top.append(titleSpan, dot);
    const meta = document.createElement("small");
    btn.append(top, meta);
    let item = null;
    btn.addEventListener("click", ev => {
      if (!ev.isTrusted || !alive()) return;
      if (mainEl.dataset.layout === "manager") applyLayout("studio");
      if (isDraft) {
        openNewChatDraft?.();
        return;
      }
      unreadSessions.delete(id);
      blinkingUntil.delete(id);
      if (fromHistory) {
        railEpoch += 1;
        studioClosedTabs.delete(id);
        studioAddedTabs.set(id, railData.history.find(candidate => candidate.id === id) || item);
        void runLive(14, JSON.stringify({ action: "open_tab", sessionID: id }), { priority: true })
          .then(res => reportTuiSync(res?.tuiSynced === true))
          .catch(() => reportTuiSync(false));
      }
      void switchSession(id, item.title);
    });
    row.append(btn);
    const closeBtn = fromHistory ? null : document.createElement("button");
    if (closeBtn) {
      closeBtn.type = "button";
      closeBtn.className = "studio-rail-close";
      closeBtn.textContent = "×";
      closeBtn.title = isDraft ? "Close new chat draft" : "Close chat tab (keeps history)";
      closeBtn.addEventListener("click", ev => {
        if (!ev.isTrusted || !alive() || closeBtn.parentNode !== row) return;
        ev.stopPropagation();
        closeTab(id);
      });
    }
    return { row, update(next, subtitle, closable) {
      item = next;
      setText(titleSpan, item.title);
      btn.dataset.baseSubtitle = subtitle;
      if (isDraft) setText(meta, subtitle);
      row.classList.toggle("is-closable", closable);
      if (closeBtn) {
        if (closable && closeBtn.parentNode !== row) row.append(closeBtn);
        else if (!closable && closeBtn.parentNode === row) row.removeChild(closeBtn);
        closeBtn.setAttribute("aria-label", isDraft ? "Close new chat draft" : `Close chat ${item.title}`);
      }
    } };
  }

  let lastFooterBase = "Loading sessions…";
  function updateFooter() {
    setText(footer, [lastFooterBase,
      railData.tuiStatus === "unavailable" ? "Saved TUI tabs could not be verified." : "",
      tuiSyncHint].filter(Boolean).join(" "));
  }

  const railHeadingOpen = _liveEl(document, "p", "studio-rail-section");
  const railHistory = _liveEl(document, "details", "studio-rail-history");
  const historySummary = _liveEl(document, "summary", "studio-rail-history-summary");
  const historyBadge = _liveEl(document, "span", "studio-sb-badge");
  const historyList = _liveEl(document, "div", "studio-rail-history-list");
  historySummary.append(_liveEl(document, "span", "", "Recent history"), historyBadge);
  railHistory.append(historySummary, historyList);
  railHistory.addEventListener("toggle", () => {
    if (!search.value.trim()) historyOpen = railHistory.open;
  });
  const tabRows = new Map(), historyRows = new Map();

  function renderRailRow(rows, item, subtitle, { closable = false, fromHistory = false, isDraft = false } = {}) {
    let record = rows.get(item.id);
    if (!record) {
      record = makeRailRow(item.id, { fromHistory, isDraft });
      rows.set(item.id, record);
    }
    record.update(item, subtitle, closable);
    return record.row;
  }

  function renderRail(overrideActiveId = null) {
    if (!railInitialized) return;
    const query = search.value.trim().toLowerCase();
    const match = item => !query || item.title.toLowerCase().includes(query) || item.id.toLowerCase().includes(query);
    const activeId = overrideActiveId || visualActiveId || getSessionId();
    const isDraft = activeId === NEW_CHAT_DRAFT_ID;
    const openTabs = computeOpenTabs();
    const openSet = new Set(openTabs.map(it => it.id));
    const shownTabs = openTabs.filter(match);
    const nonTabHist = railData.history.filter(it => !openSet.has(it.id));
    const shownHist = nonTabHist.filter(match);
    const showHistory = Boolean(query) || historyOpen;
    const draftClosable = openTabs.length > 0 || railData.history.length > 0;
    const heading = railData.tuiStatus === "valid" && openTabs.every(it => it.inTabs) ? "OPEN TUI TABS" : "OPEN TABS";

    if (openTabs.length > 0) {
      lastFooterBase = nonTabHist.length > 0
        ? `${shownTabs.length} of ${openTabs.length} open tab(s) · ${shownHist.length} history.`
        : `${shownTabs.length} of ${openTabs.length} open tab(s).`;
    } else {
      lastFooterBase = `${shownHist.length} recent session(s).`;
    }
    updateFooter();

    if (isDraft) {
      setText(convTitle, "New chat");
    } else {
      const cur = [...openTabs, ...railData.history].find(x => x.id === activeId);
      if (cur) setText(convTitle, cur.title);
    }

    const layoutKey = JSON.stringify([
      isDraft,
      draftClosable,
      heading,
      showHistory,
      query,
      shownTabs.map(it => [it.id, it.title, Boolean(it.inTabs)]),
      shownHist.map(it => [it.id, it.title]),
    ]);
    if (layoutKey === lastRailLayoutKey) {
      applyRowActivityClasses(activeId);
      return;
    }
    lastRailLayoutKey = layoutKey;

    const nodes = [];
    if (isDraft || shownTabs.length > 0) {
      setText(railHeadingOpen, heading);
      nodes.push(railHeadingOpen);
      if (isDraft) {
        nodes.push(renderRailRow(tabRows,
          { id: NEW_CHAT_DRAFT_ID, title: "New chat" },
          "Draft · not yet sent",
          { closable: draftClosable, isDraft: true },
        ));
      }
      nodes.push(...shownTabs.map(it => renderRailRow(
        tabRows, it,
        it.inTabs ? "Open TUI tab" : "Open chat tab",
        { closable: true },
      )));
    }

    if (shownHist.length > 0) {
      if (railHistory.open !== showHistory) railHistory.open = showHistory;
      setText(historyBadge, String(shownHist.length));
      nodes.push(railHistory);
    }
    const focused = document.activeElement;
    orderChildren(historyList, shownHist.map(it => renderRailRow(historyRows, it, "Workspace history", { fromHistory: true })));
    orderChildren(list, nodes);
    if (focused && document.activeElement !== focused && list.contains(focused)) focused.focus({ preventScroll: true });
    const historySet = new Set(nonTabHist.map(it => it.id));
    for (const id of tabRows.keys()) if (!openSet.has(id) && id !== NEW_CHAT_DRAFT_ID) tabRows.delete(id);
    for (const id of historyRows.keys()) if (!historySet.has(id)) historyRows.delete(id);
    applyRowActivityClasses(activeId);
  }

  search.addEventListener("input", () => renderRail());
  const syncRailActive = (activeId, nextTitle = "") => {
    const confirmed = activeId === getSessionId();
    // Keep an optimistic highlight through rail reads, without changing which
    // session owns actions while the transcript selection awaits confirmation.
    visualActiveId = confirmed ? null : activeId;
    sessionSidebarApi?.setSelection(activeId);
    if (activeId && activeId !== NEW_CHAT_DRAFT_ID) {
      if (confirmed) lastNonDraftSession = activeId;
      unreadSessions.delete(activeId);
      blinkingUntil.delete(activeId);
    }
    renderRail(activeId);
    if (nextTitle) convTitle.textContent = nextTitle;
    else if (activeId === NEW_CHAT_DRAFT_ID) convTitle.textContent = "New chat";
    else {
      const cur = [...railData.tuiTabs, ...railData.history, ...studioAddedTabs.values()].find(x => x.id === activeId);
      if (cur) convTitle.textContent = cur.title;
    }
  };

  const markSessionOpened = (sid, item = null) => {
    if (!sid || sid === NEW_CHAT_DRAFT_ID) return;
    railEpoch += 1;
    studioClosedTabs.delete(sid);
    const existing = item || [...railData.tuiTabs, ...railData.history].find(x => x.id === sid);
    studioAddedTabs.set(sid, existing || {
      id: sid, title: item?.title || sid, archived: false, inTabs: false, updated: 0, running: false, lastAssistant: "",
    });
    lastNonDraftSession = sid;
    unreadSessions.delete(sid);
    renderRail();
  };

  const renameSessionLocal = (sid, newTitle) => {
    if (!sid || !newTitle) return;
    railEpoch += 1;
    for (const arr of [railData.tuiTabs, railData.history]) {
      for (const it of arr) {
        if (it.id === sid) it.title = newTitle;
      }
    }
    const cached = studioAddedTabs.get(sid);
    if (cached) cached.title = newTitle;
    if (getSessionId() === sid) convTitle.textContent = newTitle;
    renderRail();
  };

  const syncRailManagerNav = (navActions = []) => {
    const syncSelected = () => {
      const selected = navActions.find(a => a.button.getAttribute("aria-selected") === "true");
      if (selected) inspTitle.textContent = selected.label;
    };
    for (const { button: panelBtn } of navActions) {
      panelBtn.addEventListener("click", () => queueMicrotask(syncSelected));
    }
    syncSelected();
  };

  const refreshRail = async ({ wait = false } = {}) => {
    if (!alive() || document.hidden || rail.hidden) return;
    const epoch = railEpoch;
    try {
      const data = await runLive(5, "", { wait });
      if (!alive() || document.hidden || rail.hidden || railEpoch !== epoch || !data || typeof data !== "object") return;
      const nextTuiTabs = Array.isArray(data.tuiTabs) ? data.tuiTabs : [];
      const nextHistory = Array.isArray(data.history) ? data.history : [];
      const nextTuiSet = new Set(nextTuiTabs.map(it => it.id));

      // Reconcile TUI tab reopen/close events cleanly:
      for (const sid of nextTuiSet) {
        if (!lastTuiTabSet.has(sid) && studioClosedTabs.has(sid)) {
          studioClosedTabs.delete(sid);
        }
        if (studioAddedTabs.has(sid)) studioAddedTabs.delete(sid);
      }
      for (const sid of Array.from(studioClosedTabs)) {
        if (lastTuiTabSet.has(sid) && !nextTuiSet.has(sid)) {
          studioClosedTabs.delete(sid);
        }
      }
      lastTuiTabSet = nextTuiSet;

      // Detect OpenCode talking / replying on BACKGROUND (non-current) sessions only
      const activeId = getSessionId();
      const now = Date.now();
      const allItems = new Map();
      for (const it of nextHistory) allItems.set(it.id, it);
      for (const it of nextTuiTabs) allItems.set(it.id, it);
      let blinkChanged = false;
      for (const [sid, it] of allItems.entries()) {
        const isRunning = Boolean(it.running);
        const asstId = typeof it.lastAssistant === "string" ? it.lastAssistant : "";
        if (railInitialized && sid !== activeId) {
          const wasRunning = prevRunning.get(sid) === true;
          const oldAsst = prevAssistant.get(sid) || "";
          if (isRunning) {
            blinkingUntil.set(sid, now + 3800);
            blinkChanged = true;
            unreadSessions.add(sid);
          } else if (wasRunning || (asstId && asstId !== oldAsst)) {
            blinkingUntil.set(sid, now + 4000);
            blinkChanged = true;
            unreadSessions.add(sid);
          }
        }
        prevRunning.set(sid, isRunning);
        if (asstId) prevAssistant.set(sid, asstId);
      }
      railInitialized = true;

      railData = {
        tuiTabs: nextTuiTabs,
        history: nextHistory,
        tuiStatus: typeof data.tuiStatus === "string" ? data.tuiStatus : "missing",
        workspace: typeof data.workspace === "string" ? data.workspace : "",
      };
      rail.setAttribute("aria-busy", "false");
      const liveTabs = railData.tuiStatus === "valid";
      railLive.classList.toggle("is-running", liveTabs);
      setText(railLive, liveTabs ? "● Live" : railData.tuiStatus === "saved" ? "Saved tabs" : "");
      if (railData.workspace) projName.textContent = railData.workspace;
      renderRail();
      if (blinkChanged) scheduleBlinkClear();
    } catch {
      if (alive() && !document.hidden && !rail.hidden && railEpoch === epoch && !railData.tuiTabs.length && !railData.history.length) {
        footer.textContent = "Could not load workspace sessions.";
      }
    }
  };
  let railTimer = null;
  const scheduleRailPoll = (delayMs = 2500) => {
    if (railTimer !== null) clearTimeout(railTimer);
    railTimer = null;
    if (!alive() || document.hidden) return;
    railTimer = setTimeout(async () => {
      railTimer = null;
      await refreshRail({ wait: false });
      if (alive() && !document.hidden) scheduleRailPoll(2500);
    }, delayMs);
  };
  document.addEventListener("visibilitychange", () => {
    syncRailVisibility();
    if (document.hidden && railTimer !== null) {
      clearTimeout(railTimer);
      railTimer = null;
    } else if (!document.hidden && alive()) {
      scheduleRailPoll(400);
    }
  }, listenerOptions);
  listenerOptions?.signal?.addEventListener?.("abort", () => {
    if (railTimer !== null) { clearTimeout(railTimer); railTimer = null; }
    if (blinkClearTimer !== null) { clearTimeout(blinkClearTimer); blinkClearTimer = null; }
  }, { once: true });
  scheduleRailPoll(2500);

  rail.append(railHead, search, list, footer);

  const toggleRail = document.createElement("button");
  toggleRail.type = "button";
  toggleRail.id = "studio-toggle-rail";
  toggleRail.textContent = "Sessions";
  toggleRail.setAttribute("aria-pressed", "true");
  toggleRail.addEventListener("click", ev => {
    if (!ev.isTrusted) return;
    const hidden = rail.hidden = !rail.hidden;
    syncRailVisibility();
    sessionSidebarApi?.syncVisibility();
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
  chatChoice.append(toggleRail, toggleSidebar, toggleInspector);
  refresh.hidden = true;

  // Vertical resizer between chat transcript window and chat composer box (Item 4)
  const chatSection = document.getElementById("studio-chat");
  const composerEl = document.getElementById("workspace-studio-composer");
  if (chatSection && composerEl && composerEl.parentNode === chatSection &&
      !document.getElementById("studio-divider-composer")) {
    const compDiv = document.createElement("div");
    compDiv.id = "studio-divider-composer";
    compDiv.className = "studio-chat-hsplit";
    compDiv.setAttribute("role", "separator");
    compDiv.setAttribute("aria-orientation", "horizontal");
    compDiv.setAttribute("aria-label", "Resize chat composer");
    compDiv.title = "Drag or focus and use Up/Down arrows; double-click or Enter to reset";
    compDiv.tabIndex = 0;
    const clampComposer = nextH => {
      const maxH = Math.max(180, Math.round((chatSection.clientHeight || 640) * 0.65));
      return Math.min(maxH, Math.max(96, Math.round(nextH)));
    };
    compDiv.addEventListener("pointerdown", ev => {
      if (!ev.isTrusted || ev.button !== 0) return;
      ev.preventDefault();
      ev.stopPropagation();
      const win = document.defaultView;
      const box = composerEl.querySelector?.(".compose") || composerEl;
      const startY = ev.clientY;
      const startH = box.getBoundingClientRect().height || 116;
      const onMove = me => {
        if (!(me.buttons & 1)) { stopDrag(); return; }
        chatSection.style.setProperty("--studio-composer-h", `${clampComposer(startH - (me.clientY - startY))}px`);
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
    compDiv.addEventListener("dblclick", ev => {
      if (!ev.isTrusted) return;
      chatSection.style.removeProperty("--studio-composer-h");
    });
    compDiv.addEventListener("keydown", ev => {
      if (!ev.isTrusted) return;
      if (ev.key === "Enter") {
        chatSection.style.removeProperty("--studio-composer-h");
        return;
      }
      if (ev.key !== "ArrowUp" && ev.key !== "ArrowDown") return;
      ev.preventDefault();
      const dir = ev.key === "ArrowUp" ? 1 : -1;
      const win = document.defaultView;
      const box = composerEl.querySelector?.(".compose") || composerEl;
      const cur = parseFloat(win?.getComputedStyle(chatSection).getPropertyValue("--studio-composer-h"))
        || box.getBoundingClientRect().height || 116;
      chatSection.style.setProperty("--studio-composer-h", `${clampComposer(cur + dir * 20)}px`);
    });
    chatSection.insertBefore(compDiv, composerEl);
  }

  const filePreviewApi = mountLiveFilePreview({
    document, mainEl, alive, runLive, listenerOptions,
  });
  handleLivePanel = mountLiveStudioPanels({
    document, mainEl, status, alive, runLive, listenerOptions, onDashboardPrefsChange,
  });
  sessionSidebarApi = mountSessionSidebar({
    document, rail, beforeNode: footer, alive, runLive, getSessionId, listenerOptions,
  });
  applyLayout("studio", "inspector");
  return Object.freeze({
    syncRailActive,
    syncRailManagerNav,
    refreshRail,
    refreshSidebar: sessionSidebarApi.refresh,
    handleLivePanel,
    hydrateDashboardPrefs: handleLivePanel.hydrateDashboardPrefs,
    markSessionOpened,
    renameSessionLocal,
    notifyAssistantTalked,
    setSessionBlink,
    reportTuiSync,
    applyLayout,
    focusRailSearch: () => {
      if (rail.hidden) {
        rail.hidden = false;
        syncRailVisibility();
        sessionSidebarApi?.syncVisibility();
        mainEl.dataset.railHidden = "false";
        toggleRail.setAttribute("aria-pressed", "true");
      }
      search.focus();
    },
    filePreview: filePreviewApi,
  });
}

function _b64ToBlob(b64, mime) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new Blob([bytes], { type: mime || "application/octet-stream" });
}

const MAX_PREVIEW_LINES = 5000;
const MAX_PREVIEW_NODES = 25000;
const _PREVIEW_OVERFLOW = Symbol("preview-overflow");

// Renders the longest halving of the text that stays within the node budget.
function _boundedMarkdown(document, text) {
  let shown = text;
  for (;;) {
    let left = MAX_PREVIEW_NODES;
    const spend = () => { if (left-- <= 0) throw _PREVIEW_OVERFLOW; };
    const counted = {
      createElement: tag => { spend(); return document.createElement(tag); },
      createTextNode: value => { spend(); return document.createTextNode(value); },
    };
    try {
      return { node: renderMarkdown(counted, shown), shown };
    } catch (error) {
      if (error !== _PREVIEW_OVERFLOW) throw error;
    }
    const half = Math.floor(shown.length / 2);
    const cut = shown.lastIndexOf("\n", half);
    shown = shown.slice(0, cut > 0 ? cut : half);
  }
}

export function mountLiveFilePreview({ document, mainEl, alive, runLive, listenerOptions }) {
  const win = document.defaultView;
  let activeBlobUrl = null;
  let reqSeq = 0;

  const modal = document.createElement("div");
  modal.id = "studio-file-preview-modal";
  modal.className = "studio-fp-backdrop";
  modal.hidden = true;
  const dialog = document.createElement("section");
  dialog.className = "studio-fp-dialog";
  dialog.setAttribute("role", "dialog");
  dialog.setAttribute("aria-modal", "true");
  dialog.setAttribute("aria-labelledby", "studio-fp-title");

  const head = document.createElement("header");
  head.className = "studio-fp-head";
  const titleWrap = document.createElement("div");
  titleWrap.className = "studio-fp-title-wrap";
  const titleEl = document.createElement("h3");
  titleEl.id = "studio-fp-title";
  titleEl.className = "studio-fp-title";
  const metaEl = document.createElement("span");
  metaEl.className = "studio-fp-meta";
  titleWrap.append(titleEl, metaEl);
  const actions = document.createElement("div");
  actions.className = "studio-fp-actions";
  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.className = "studio-fp-close";
  closeBtn.textContent = "×";
  closeBtn.setAttribute("aria-label", "Close file preview");
  head.append(titleWrap, actions, closeBtn);

  const statusBar = document.createElement("p");
  statusBar.className = "studio-fp-status";
  statusBar.setAttribute("role", "status");
  statusBar.hidden = true;

  const body = document.createElement("div");
  body.className = "studio-fp-body";
  const hostNote = document.createElement("p");
  hostNote.className = "studio-fp-note";
  hostNote.hidden = true;
  const showHostNote = note => {
    hostNote.textContent = typeof note === "string" ? note : "";
    hostNote.hidden = !hostNote.textContent;
  };
  const cutNote = document.createElement("p");
  cutNote.className = "studio-fp-note studio-fp-truncated";
  cutNote.hidden = true;
  const showCutNote = shown => {
    cutNote.textContent = shown ? `Preview truncated: showing ${shown}.` : "";
    cutNote.hidden = !shown;
  };
  dialog.append(head, statusBar, hostNote, cutNote, body);
  modal.append(dialog);
  mainEl.append(modal);

  function revokeBlob() {
    if (activeBlobUrl && win?.URL?.revokeObjectURL) {
      try { win.URL.revokeObjectURL(activeBlobUrl); } catch { /* ignore */ }
    }
    activeBlobUrl = null;
  }

  function close() {
    reqSeq += 1;
    revokeBlob();
    modal.hidden = true;
    statusBar.hidden = true;
    statusBar.textContent = "";
    showHostNote("");
    showCutNote("");
    actions.replaceChildren();
    body.replaceChildren();
  }

  closeBtn.addEventListener("click", ev => { if (ev.isTrusted) close(); });
  modal.addEventListener("click", ev => {
    if (ev.isTrusted && ev.target === modal) close();
  });
  document.addEventListener("keydown", ev => {
    if (!modal.hidden && ev.key === "Escape") {
      ev.preventDefault();
      close();
    }
  }, listenerOptions);
  if (win?.addEventListener) {
    win.addEventListener("pagehide", revokeBlob, { once: true });
  }

  function setStatus(msg) {
    if (!msg) {
      statusBar.hidden = true;
      statusBar.textContent = "";
    } else {
      statusBar.textContent = msg;
      statusBar.hidden = false;
    }
  }

  function previewLines(text) {
    return String(text ?? "").replace(/\r\n?/gu, "\n").split("\n");
  }

  function renderCodeLines(text, highlightLine = null) {
    const ol = document.createElement("ol");
    ol.className = "studio-fp-code";
    const lines = previewLines(text);
    // A highlighted line past the limit moves the shown window around it.
    const start = highlightLine > MAX_PREVIEW_LINES && highlightLine <= lines.length
      ? Math.min(highlightLine - MAX_PREVIEW_LINES / 2 - 1, lines.length - MAX_PREVIEW_LINES)
      : 0;
    const end = Math.min(lines.length, start + MAX_PREVIEW_LINES);
    showCutNote(end - start < lines.length ? `lines ${start + 1}–${end} of ${lines.length}` : "");
    let targetEl = null;
    for (let i = start; i < end; i++) {
      const li = document.createElement("li");
      li.className = "studio-fp-line";
      const ln = document.createElement("span");
      ln.className = "studio-fp-ln";
      ln.textContent = String(i + 1);
      const code = document.createElement("span");
      code.className = "studio-fp-src";
      code.textContent = lines[i] || " ";
      li.append(ln, code);
      if (highlightLine === i + 1) {
        li.classList.add("is-highlight");
        targetEl = li;
      }
      ol.append(li);
    }
    return { ol, targetEl };
  }

  function makeBtn(label, onClick, cls = "studio-fp-btn") {
    const b = document.createElement("button");
    b.type = "button";
    b.className = cls;
    b.textContent = label;
    b.addEventListener("click", ev => { if (ev.isTrusted) void onClick(b); });
    return b;
  }

  function triggerBlobDownload(blob, filename) {
    if (!win?.URL?.createObjectURL) return;
    const href = win.URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = href;
    a.download = filename || "file";
    document.body?.appendChild?.(a);
    a.click();
    a.remove?.();
    setTimeout(() => { try { win.URL.revokeObjectURL(href); } catch { /* ignore */ } }, 2000);
  }

  async function open(path, line = null) {
    if (!alive() || typeof path !== "string" || !path) return;
    const seq = ++reqSeq;
    revokeBlob();
    titleEl.textContent = line ? `${path}:${line}` : path;
    metaEl.textContent = "Loading…";
    setStatus("");
    showHostNote("");
    showCutNote("");
    actions.replaceChildren();
    body.replaceChildren(_liveEl(document, "p", "studio-fp-loading", "Loading workspace file…"));
    modal.hidden = false;
    closeBtn.focus?.();

    let res;
    try {
      res = await runLive(
        15,
        JSON.stringify(line ? { action: "preview", path, line } : { action: "preview", path }),
        { priority: true },
      );
    } catch {
      res = null;
    }
    if (!alive() || seq !== reqSeq) return;
    if (!res || res.ok !== true) {
      metaEl.textContent = "Unavailable";
      body.replaceChildren(_liveEl(
        document,
        "p",
        "studio-fp-error",
        res?.message || "Workspace file could not be previewed.",
      ));
      return;
    }

    const displayPath = res.line ? `${res.relPath}:${res.line}` : res.relPath;
    titleEl.textContent = displayPath;
    metaEl.textContent = `${res.mime || res.kind} · ${_formatBytesShort(res.size || 0)}`;

    const actionBtns = [];
    actionBtns.push(makeBtn("Copy path", async btn => {
      try {
        await win?.navigator?.clipboard?.writeText?.(res.relPath);
        btn.textContent = "Copied";
        setTimeout(() => { if (alive()) btn.textContent = "Copy path"; }, 1400);
      } catch {
        setStatus("Clipboard copy unavailable in this browser.");
      }
    }));

    let fileBlob = null;
    if (res.kind === "image" || res.kind === "pdf") {
      fileBlob = _b64ToBlob(res.dataB64 || "", res.mime);
      if (win?.URL?.createObjectURL) activeBlobUrl = win.URL.createObjectURL(fileBlob);
    } else if (typeof res.text === "string") {
      fileBlob = new Blob([res.text], { type: `${res.mime || "text/plain"};charset=utf-8` });
    }

    if (fileBlob) {
      actionBtns.push(makeBtn("Download", () => triggerBlobDownload(fileBlob, res.name)));
    }
    if ((res.kind === "image" || res.kind === "pdf") && activeBlobUrl) {
      const openTab = document.createElement("a");
      openTab.className = "studio-fp-btn";
      openTab.href = activeBlobUrl;
      openTab.target = "_blank";
      openTab.rel = "noopener noreferrer";
      openTab.textContent = "Open in tab";
      actionBtns.push(openTab);
    }
    showHostNote(res.hostOpenNote);
    if (res.hostOpenAllowed === true) {
      actionBtns.push(makeBtn("Open on Host", async btn => {
        btn.disabled = true;
        setStatus("Opening verified copy on host…");
        try {
          const r = await runLive(
            15,
            JSON.stringify({ action: "open_host", path: res.relPath }),
            { priority: true },
          );
          setStatus(r?.message || (r?.ok ? "Opened on host." : "Host open refused."));
        } catch {
          setStatus("Host open failed.");
        } finally {
          btn.disabled = false;
        }
      }, "studio-fp-btn is-accent"));
    }

    if (res.kind === "image" && activeBlobUrl) {
      const stage = document.createElement("div");
      stage.className = "studio-fp-image-stage";
      const img = document.createElement("img");
      img.className = "studio-fp-img";
      img.alt = res.name || "Workspace image";
      img.src = activeBlobUrl;
      img.addEventListener("load", () => {
        if (seq === reqSeq && img.naturalWidth > 0) {
          metaEl.textContent = `${res.mime} · ${img.naturalWidth}×${img.naturalHeight} · ${_formatBytesShort(res.size || 0)}`;
        }
      });
      stage.append(img);
      body.replaceChildren(stage);
    } else if (res.kind === "markdown") {
      // Only the source view can highlight a requested line.
      let mode = res.line ? "source" : "rendered";
      const drawMd = () => {
        if (mode === "rendered") {
          const lines = previewLines(res.text);
          const head = lines.slice(0, MAX_PREVIEW_LINES).join("\n");
          const { node, shown } = _boundedMarkdown(document, head);
          const count = shown.split("\n").length;
          if (shown.length < head.length && !head.startsWith(`${shown}\n`)) {
            showCutNote(`the start of the file, up to part of line ${count} of ${lines.length}`);
          } else {
            showCutNote(count < lines.length ? `lines 1–${count} of ${lines.length}` : "");
          }
          const wrap = document.createElement("div");
          wrap.className = "studio-fp-md";
          wrap.append(node);
          body.replaceChildren(wrap);
        } else {
          const { ol, targetEl } = renderCodeLines(res.text || "", res.line || null);
          body.replaceChildren(ol);
          targetEl?.scrollIntoView?.({ block: "center" });
        }
      };
      const toggleBtn = makeBtn(mode === "rendered" ? "Source" : "Rendered", btn => {
        mode = mode === "rendered" ? "source" : "rendered";
        btn.textContent = mode === "rendered" ? "Source" : "Rendered";
        drawMd();
      });
      actionBtns.unshift(toggleBtn);
      drawMd();
    } else if (res.kind === "html") {
      let mode = "source";
      const drawHtml = () => {
        if (mode === "preview" && typeof res.sanitizedHtml === "string") {
          const frame = document.createElement("iframe");
          frame.className = "studio-fp-iframe";
          frame.setAttribute("sandbox", "");
          frame.title = `Sanitized preview of ${res.name}`;
          frame.srcdoc = res.sanitizedHtml;
          showCutNote("");
          body.replaceChildren(frame);
        } else {
          const { ol, targetEl } = renderCodeLines(res.text || "", res.line || null);
          body.replaceChildren(ol);
          targetEl?.scrollIntoView?.({ block: "center" });
        }
      };
      if (typeof res.sanitizedHtml === "string") {
        actionBtns.unshift(makeBtn("Sanitized preview", btn => {
          mode = mode === "source" ? "preview" : "source";
          btn.textContent = mode === "source" ? "Sanitized preview" : "Source";
          drawHtml();
        }));
      }
      drawHtml();
    } else if (res.kind === "pdf") {
      const card = document.createElement("div");
      card.className = "studio-fp-pdf-card";
      card.append(
        _liveEl(document, "p", "", `${res.name} (${_formatBytesShort(res.size || 0)})`),
        _liveEl(document, "p", "studio-fp-pdf-note", "PDFs open in your browser's native viewer tab or can be downloaded directly."),
      );
      body.replaceChildren(card);
    } else {
      const { ol, targetEl } = renderCodeLines(res.text || "", res.line || null);
      body.replaceChildren(ol);
      targetEl?.scrollIntoView?.({ block: "center" });
    }

    actions.replaceChildren(...actionBtns);
  }

  // Delegated click listener on #studio-chat: zero auto-fetch on render; strictly on trusted user click!
  const chatEl = document.getElementById("studio-chat") || mainEl;
  chatEl.addEventListener("click", ev => {
    if (!ev.isTrusted || !alive()) return;
    const btn = ev.target?.closest?.("button.studio-file-link[data-file-path]");
    if (!btn) return;
    const fpath = btn.getAttribute?.("data-file-path") || btn.dataset?.filePath;
    const rawLine = btn.getAttribute?.("data-file-line") || btn.dataset?.fileLine;
    const fline = rawLine ? Number(rawLine) : null;
    if (fpath) {
      ev.preventDefault();
      void open(fpath, Number.isSafeInteger(fline) && fline > 0 ? fline : null);
    }
  }, listenerOptions);

  return Object.freeze({ open, close, modal });
}

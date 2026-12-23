// Manager read panels and the opt-in reader for the isolated manager document.
import "./web_manager_session_panel.mjs";
import { mountWorkspaceProposals } from "./web_manager_operation_panels.mjs";
import { mountLogsCopy } from "./web_manager_logs_copy.mjs";

const panelKinds = ["status", "sessions", "logs", "storage"];
const sources = { activity: "Activity", preparation: "Preparation" };
const levels = { debug: "Debug and higher", info: "Info and higher", warn: "Warning and higher", error: "Errors only" };
const levelValues = Object.keys(levels);
const logLimit = 100;
const filterLimit = 128;
const maxCount = 2 ** 31 - 1;
const maxCores = 65_536;
const unknown = "Unknown";
const mounted = new WeakSet();
const managerOrigin = /^https?:\/\/manager\.[0-9a-f]{32}\.localhost:[1-9][0-9]{0,4}$/u;
const word32 = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/u;
const readChallenge = "/oc-box/studio/read/challenge/";
const readConfirm = "/oc-box/studio/read/confirm/";
const readTimeout = 8000;
const followDelay = 2500;
const followWindow = 600_000;
const operations = {
  status: { capability: "status", limit: 2048 },
  sessions: { capability: "sessions", limit: 16 * 1024 },
  logs: { capability: "logs", limit: 64 * 1024 },
  storage: { capability: "storage", limit: 2048 },
  measure: { capability: "storage-measure", limit: 2048 },
};
const formType = "application/x-www-form-urlencoded";
const hmac256 = { name: "HMAC", hash: "SHA-256" };

export function mountFactoryModelCatalog(panel, runRead, onChange, listenerOptions) {
  const document = panel.ownerDocument;
  const status = panel.querySelector("[data-factory-model-status]");
  const groups = new Map(Array.from(panel.querySelectorAll("[data-factory-model-picks]"), fieldset => [
    fieldset.form, { fieldset, selects: Array.from(fieldset.querySelectorAll("select")) },
  ]));
  const legacy = panel.querySelectorAll("[data-factory-legacy-model]");
  const lifetime = 10000;
  let scope = null, reading = null, timer = null, expires = 0;
  let models = new Map(), signature = null;
  let notice = "";

  function option(value, label) {
    const node = document.createElement("option");
    node.value = value;
    node.textContent = label;
    return node;
  }

  function report() {
    // A vanished choice stays selected and is named; never substitute another model.
    const missing = !models.size ? [] : Array.from(groups.values(), ({ fieldset, selects }) => selects
      .filter(select => select.value && !models.has(select.value))
      .map(select => `${select.value} (${fieldset.querySelector("legend").textContent} · ${
        select.parentElement.firstChild.textContent.trim()})`)).flat();
    const message = !scope ? "" :
      notice || (missing.length ? `Unavailable model: ${missing.join(", ")}. Choose another model.` : "");
    status.hidden = !message;
    status.textContent = message;
  }

  function display(message) {
    notice = message;
    for (const label of legacy) {
      label.hidden = !!scope;
      label.querySelector("input").disabled = !!scope;
    }
    for (const { fieldset, selects } of groups.values()) {
      fieldset.hidden = !scope;
      fieldset.disabled = !models.size;
      for (const select of selects) {
        const selected = select.value;
        select.replaceChildren(option("", select.dataset.factoryModelRole ? "Use default model" : "Choose a model"));
        for (const [model, label] of models) {
          select.append(option(model, model === label ? model : `${label} (${model})`));
        }
        if (selected && !models.has(selected)) {
          const missing = option(selected, `${selected} (unavailable)`);
          missing.disabled = true;
          select.append(missing);
        }
        select.value = selected;
      }
    }
    report();
  }

  function clear(message) {
    clearTimeout(timer);
    expires = 0;
    signature = null;
    models.clear();
    display(message);
  }

  async function refresh(target) {
    if (reading === target) return;
    reading = target;
    const deadline = performance.now() + lifetime;
    try {
      const { catalog } = await runRead(23, JSON.stringify(target), { wait: true }) ?? {};
      if (scope !== target) return;
      if (catalog?.workspace_id !== target.workspace_id || catalog.generation !== target.generation ||
          !Array.isArray(catalog.models) || performance.now() >= deadline) throw new TypeError();
      const rows = new Map(catalog.models.map(({ model, label }) => {
        if (typeof model !== "string" || !model || typeof label !== "string" || !label) throw new TypeError();
        return [model, label];
      }));
      if (rows.size !== catalog.models.length) throw new TypeError();
      clearTimeout(timer);
      expires = deadline;
      timer = setTimeout(() => {
        if (scope !== target) return;
        clear("Factory model catalog expired.");
        onChange();
      }, Math.max(0, expires - performance.now()));
      const next = JSON.stringify(catalog.models);
      if (signature !== next) {
        signature = next;
        models = rows;
        display(rows.size ? "" : "No enabled chat models are available to Factory.");
      }
      onChange();
    } catch {
      if (scope !== target) return;
      clear("Factory model catalog unavailable.");
      onChange();
    } finally {
      if (reading === target) reading = null;
    }
  }

  for (const { fieldset } of groups.values()) {
    fieldset.addEventListener("change", () => { report(); onChange(); }, listenerOptions);
  }
  return {
    sync(snapshot) {
      if (!snapshot?.capabilities.includes("model_catalog")) {
        if (scope) {
          scope = null;
          clear("");
        }
        return;
      }
      const { workspace_id, generation } = snapshot;
      if (scope?.workspace_id !== workspace_id || scope.generation !== generation) {
        scope = { workspace_id, generation };
        clear("Loading Factory models…");
      }
      void refresh(scope);
    },
    modelsFor(form) {
      if (!scope || performance.now() >= expires) return null;
      const [primary, ...overrides] = groups.get(form).selects;
      if (!models.has(primary.value)) return null;
      const assignments = overrides.map(select => [select.dataset.factoryModelRole, select.value || primary.value]);
      return assignments.every(([, model]) => models.has(model)) ? Object.fromEntries(assignments) : null;
    },
    resetForm(form) {
      const { selects } = groups.get(form);
      const selected = selects.map(select => select.value);
      form.reset();
      selects.forEach((select, index) => { select.value = selected[index]; });
    },
  };
}

const sampleTime = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{6})?\+00:00$/u;
const logTime = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u;
// This is the display-only vocabulary of activity_log.format_event after the
// workspace ID is removed. Do not treat arbitrary key=value text as metadata.
const words = text => new Set(text.trim().split(/\s+/u));
const activityEvents = words(`command.started command.finished command.failed tui.started tui.finished
  session.archived session.unarchived session.deleted session.favorited lifecycle.stage lifecycle.notice
  history.cancel history.wait history.pass history.recovery history.result factory.failed`);
const preparationEvents = words("preparation.started preparation.finished");
const preparationCommands = words("start reset sync web runtime-check");
const preparationStages = words(`container-image baseline-packages baseline-tools native-cli-install
  plugin-dependencies native-preflight native-preflight-stage native-preflight-probe native-preflight-cleanup`);
const stages = words(`backend version workspace container credentials configuration bootstrap dependencies service
  session client history-cancel history-wait history-sync history-recovery standalone private-endpoint post-stop-reader
  foreground-query background-query poll-delay shutdown`);
// Errno and signal names differ between systems, and Python has checked them.
const systemCause = /^(?:E|SIG)[A-Z0-9]{1,20}$/u;
const causeWords = words(`check timeout closed exit invalid http other OSError ValueError TypeError KeyError
  IndexError AttributeError RuntimeError MemoryError RecursionError UnicodeDecodeError JSONDecodeError
  RemoteDisconnected BadStatusLine IncompleteRead`);
const logCategories = {
  command: words(`start stop sync reset repair terminal web upgrade secrets credentials backup backup-info
    restore purge list distros status doctor runtime-check completion tui sessions`),
  stage: new Set([...stages, ...preparationStages]),
  outcome: words("success failure cancelled refused unavailable"),
  reason: words(`timeout transport pending verification unsupported-version cleanup-unverified cancelled
    refused startup-failed holder-active schema io interrupted not-needed sync-failed scope-unavailable
    client-failed source-unavailable stop-requested video-state machine-state blob-state host-service-state
    build-plugin-failed stage-image scratch-creation write-unclean`),
  step: words(`platform kernel landlock userns mounts network seccomp layout setup descriptors paths walk
    fork init command exec launch forwarder server-start server-request server-exit reap engine`),
};
const logMetrics = words(`sessions exported unchanged updated pending interrupted inventory_ms db_hash_ms
  archive_check_ms export_ms archive_ms destination_ms db_fastpath_hits foreground jobs_running
  jobs_completed jobs_error jobs_cancelled shell subagent image video codemode complete_pairs foreground_queries
  background_queries foreground_total_ms foreground_max_ms background_total_ms background_max_ms remaining_ms
  last_complete_age_ms opencode_major opencode_minor opencode_patch pending_assistant_tail pending_running_shell
  pending_running_compaction pending_active_session pending_source_changed pending_unavailable
  bg_synced bg_cli_fallback bg_skipped_busy bg_deferred_host bg_deferred_large bg_errors`);

const containerStates = ["configured", "created", "running", "stopped", "paused", "exited",
  "removing", "stopping", "missing", "unavailable"];
const projectStates = ["present", "missing directory", "replaced directory", "invalid marker",
  "marker mismatch", "marker missing", "identity changed", "inaccessible"];
const homeStates = ["present", "missing", "unavailable"];
const healthStates = ["starting", "healthy", "unhealthy"];

const number = (maximum, fractional = false) => value =>
  Number.isFinite(value) && value >= 0 && value <= maximum &&
    (fractional || Number.isSafeInteger(value));
const amount = number(Number.MAX_SAFE_INTEGER);
const count = number(maxCount);
const boolean = value => typeof value === "boolean";
const category = values => value => values.includes(value);
const title = value => value[0].toUpperCase() + value.slice(1);
const yesNo = value => value ? "Yes" : "No";
const rawBytes = value => `${value} B`;
const byteUnits = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
const bytes = value => {
  if (value < 1024) return `${value} B`;
  let size = value;
  let unit = 0;
  while (size >= 1024 && unit < byteUnits.length - 1) {
    size /= 1024;
    unit += 1;
  }
  return `${size.toFixed(size >= 100 ? 1 : 2)} ${byteUnits[unit]}`;
};
const seconds = value => {
  if (value < 60) return `${value} s`;
  const days = Math.floor(value / 86400);
  const hours = Math.floor((value % 86400) / 3600);
  const mins = Math.floor((value % 3600) / 60);
  const secs = value % 60;
  if (days) return `${days}d ${hours}h ${mins}m`;
  if (hours) return `${hours}h ${mins}m ${secs}s`;
  return `${mins}m ${secs}s`;
};
const percent = value => `${Math.round(value * 100) / 100}%`;
const quota = format => value => value === 0 ? "0 (no reported limit)" : format(value);
const utc = value => value.replace("T", " ").replace(/(?:Z|\+00:00)$/u, " UTC");
const fullMatch = (pattern, value) => typeof value === "string" && pattern.exec(value)?.[0] === value;

function timestamp(pattern, value) {
  if (typeof value !== "string" || value.length > 32 || !fullMatch(pattern, value)) return false;
  const parsed = new Date(value);
  return Number.isFinite(parsed.valueOf()) && parsed.getUTCFullYear() >= 1 &&
    parsed.toISOString().slice(0, 19) === value.slice(0, 19);
}

// Field specifications jointly define the closed projection and its display.
const sample = ["sampled_at", "Sampled (UTC)", value => timestamp(sampleTime, value), utc];
const project = ["project_status", "Project directory", category(projectStates), title];
const statusFields = [
  sample, ["state", "Container state", category(containerStates), title], project,
  ["health", "Container health", category(healthStates), title],
  ["restore_incomplete", "Incomplete restore", boolean, yesNo],
  ["uptime_seconds", "Uptime", amount, seconds],
  ["exit_code", "Exit code", number(255)],
  ["oom_killed", "Out-of-memory kill", boolean, yesNo],
  ["restarts", "Restarts", count],
];
const metricFields = [
  ["cpu_percent", "CPU (100% = one core)", number(maxCores * 100, true), percent],
  ["memory_bytes", "Memory used", amount, bytes],
  ["memory_limit_bytes", "Sampled memory limit", amount, bytes],
  ["memory_percent", "Memory usage", number(100, true), percent],
  ["pids", "Processes", count],
  ["block_read_bytes", "Block reads", amount, bytes],
  ["block_write_bytes", "Block writes", amount, bytes],
];
const limitFields = [
  ["cpu_cores", "CPU quota", number(maxCores, true), quota(value => `${value} cores`)],
  ["memory_bytes", "Memory limit", amount, quota(bytes)],
  ["pids", "Process limit", count, quota(String)],
];
const storageFields = [
  sample, project, ["private_home_state", "Private home", category(homeStates), title],
  ["writable_layer_bytes", "Writable container layer", amount, bytes],
  ["rootfs_bytes", "Root filesystem (may include shared layers)", amount, bytes],
  ["private_home_bytes", "Private home size", amount, bytes],
  ["project_bytes", "Project size", amount, bytes],
];
const rawStorageFields = [
  sample, project, ["private_home_state", "Private home", category(homeStates), title],
  ["writable_layer_bytes", "Writable container layer", amount, rawBytes],
  ["rootfs_bytes", "Root filesystem (may include shared layers)", amount, rawBytes],
  ["private_home_bytes", "Private home size", amount, rawBytes],
  ["project_bytes", "Project size", amount, rawBytes],
];

function dataValue(record, key) {
  const field = Object.getOwnPropertyDescriptor(record, key);
  if (!field?.enumerable || !Object.hasOwn(field, "value")) throw new TypeError();
  return field.value;
}

function fields(record, keys) {
  if (!record || typeof record !== "object") throw new TypeError();
  const proto = Object.getPrototypeOf(record);
  if ((proto !== Object.prototype && proto !== null) ||
      Reflect.ownKeys(record).length !== keys.length) throw new TypeError();
  return Object.fromEntries(keys.map(key => [key, dataValue(record, key)]));
}

const fieldNames = spec => spec.map(([name]) => name);

function logSelection(source, level) {
  return typeof source === "string" && Object.hasOwn(sources, source) &&
    typeof level === "string" && Object.hasOwn(levels, level);
}

function logMessage(source, message) {
  if (typeof message !== "string" || message.length > 1024) return false;
  const [event, ...tokens] = message.split(" ");
  const preparation = source === "preparation";
  if (!(preparation ? preparationEvents : activityEvents).has(event)) return false;
  const seen = new Set();
  for (const token of tokens) {
    const [key, value, extra] = token.split("=");
    if (value === undefined || extra !== undefined || seen.has(key)) return false;
    seen.add(key);
    if ((key === "step" || key === "cause") && event !== "factory.failed") return false;
    if (key === "cause") {
      if (!causeWords.has(value) && !systemCause.test(value)) return false;
    } else if (Object.hasOwn(logCategories, key)) {
      const choices = !preparation ? logCategories[key] :
        key === "command" ? preparationCommands : key === "stage" ? preparationStages : logCategories[key];
      if (!choices.has(value)) return false;
    } else {
      const integer = Number(value);
      if (!Number.isSafeInteger(integer) || String(integer) !== value) return false;
      if (key === "exit_code" ? Math.abs(integer) > 255 :
          key === "duration_ms" ? integer < 0 :
          !logMetrics.has(key) || !count(integer)) return false;
    }
  }
  return !preparation || (seen.has("command") && seen.has("stage"));
}

function readings(record, spec) {
  return spec.map(([name, label, check, format = String]) => {
    const value = record[name];
    if (value !== null && !check(value)) throw new TypeError();
    return [label, value === null ? unknown : format(value)];
  });
}

function checkedLogs(raw, query) {
  const result = fields(raw, ["source", "level", "state", "truncated", "entries"]);
  const { entries, state, truncated } = result;
  if (!logSelection(query.source, query.level) ||
      result.source !== query.source || result.level !== query.level ||
      !Array.isArray(entries) || Object.getPrototypeOf(entries) !== Array.prototype ||
      entries.length > logLimit || Reflect.ownKeys(entries).length !== entries.length + 1 ||
      state !== (entries.length ? "available" : "empty-or-unavailable") ||
      !boolean(truncated) || (truncated && entries.length !== logLimit)) throw new TypeError();
  const minimum = levelValues.indexOf(query.level);
  result.entries = Array.from({ length: entries.length }, (_, index) => {
    const entry = fields(dataValue(entries, String(index)), ["timestamp", "level", "message"]);
    if (!timestamp(logTime, entry.timestamp) || levelValues.indexOf(entry.level) < minimum ||
        !logMessage(query.source, entry.message)) throw new TypeError();
    return entry;
  });
  return result;
}

function sameLogs(a, b) {
  return a !== null && a.source === b.source && a.level === b.level &&
    a.truncated === b.truncated && a.entries.length === b.entries.length &&
    a.entries.every(({ timestamp, level, message }, i) =>
      timestamp === b.entries[i].timestamp && level === b.entries[i].level &&
      message === b.entries[i].message);
}

function element(document, tag, className = "", copy = "") {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (copy) node.textContent = copy;
  return node;
}

function button(document, label) {
  const node = element(document, "button", "workspace-action", label);
  node.type = "button";
  return node;
}

function selectField(document, label, options, initial) {
  const field = element(document, "label", "workspace-manager-field");
  const select = element(document, "select");
  for (const [value, caption] of Object.entries(options)) {
    const option = element(document, "option", "", caption);
    option.value = value;
    select.append(option);
  }
  select.value = initial;
  field.append(element(document, "span", "", label), select);
  return [field, select];
}

function table(document, caption, labels, rows, { rowHeaders = false, log = false } = {}) {
  const scroll = element(document, "div", "workspace-manager-table-scroll" +
    (log ? " workspace-manager-session-table" : ""));
  const result = element(document, "table", "workspace-manager-table");
  result.setAttribute("aria-label", caption);
  const head = element(document, "thead");
  const headers = element(document, "tr");
  for (const label of labels) {
    const cell = element(document, "th", "", label);
    cell.scope = "col";
    headers.append(cell);
  }
  head.append(headers);
  const body = element(document, "tbody");
  for (const values of rows) {
    const row = element(document, "tr");
    values.forEach((value, index) => {
      const heading = rowHeaders && index === 0;
      const cell = element(document, heading ? "th" : "td", "", value);
      if (heading) cell.scope = "row";
      row.append(cell);
    });
    body.append(row);
  }
  result.append(head, body);
  scroll.append(result);
  return scroll;
}

function statusReadings(raw) {
  const data = fields(raw, [...fieldNames(statusFields), "metrics", "effective_limits"]);
  const metrics = fields(data.metrics, fieldNames(metricFields));
  if (data.state !== "running" &&
      (data.uptime_seconds !== null || Object.values(metrics).some(value => value !== null))) {
    throw new TypeError();
  }
  return [
    ["Container snapshot", readings(data, statusFields)],
    ["Sampled resource usage", readings(metrics, metricFields)],
    ["Observed limits", readings(fields(data.effective_limits, fieldNames(limitFields)), limitFields)],
  ];
}

function statusResult(document, raw) {
  const grid = element(document, "div", "workspace-manager-grid");
  for (const [name, rows] of statusReadings(raw)) {
    const card = element(document, "section", "workspace-manager-card");
    card.append(element(document, "h3", "", name),
      table(document, name, ["Reading", "Value"], rows, { rowHeaders: true }));
    grid.append(card);
  }
  return grid;
}

function storageReadings(raw, { humanBytes = true } = {}) {
  const spec = humanBytes ? storageFields : rawStorageFields;
  const data = fields(raw, fieldNames(spec));
  if ((data.project_bytes !== null && data.project_status !== "present") ||
      (data.private_home_bytes !== null && data.private_home_state !== "present")) {
    throw new TypeError();
  }
  return readings(data, spec);
}

/**
 * The authorized same-origin adapter implements `request(query, {signal})`
 * for ReadQuery and pins the previous page when stepping through Sessions.
 * `ownsMount` fences DOM updates to the original document. `permits` gates
 * each action; `canFollow` and `eligible` gate follow exchanges.
 * `show()` only renders. On view exit or unmount, discard the view's handles;
 * aborting the view does not prove host completion or transport retirement.
 */
export function createManagerReadPanels(mount, {
  request, ownsMount = () => true, permits = () => true, canFollow = () => true, sessions,
  sessionActions, sessionTree, sessionBackup, sessionFavorites, openSession = null,
  humanBytes = true,
} = {}) {
  if (mount?.localName !== "div" || mount.hasChildNodes() ||
      mounted.has(mount) || typeof request !== "function" || typeof ownsMount !== "function" ||
      typeof permits !== "function" || typeof canFollow !== "function") {
    throw new TypeError("Manager reads require their own empty mount and request adapter.");
  }
  mounted.add(mount);
  const document = mount.ownerDocument;
  const window = document.defaultView ?? globalThis;
  // The paired document prepares its reader before host approval. This local
  // cap never grants/renews access; every snapshot still checks host expiry.
  const followUntil = window.performance.now() + followWindow;
  let active = null;
  let pending = null;
  let destroyed = false;

  function sync() {
    if (active === null) return;
    const cancelling = pending !== null && pending.controller.signal.aborted;
    for (const control of active.requests) control.disabled = pending !== null || Boolean(active.follow);
    if (active.followControl) {
      active.followControl.textContent = active.follow ? "Pause follow" : "Follow logs";
      active.followControl.disabled = !active.follow && (pending !== null || !pageVisible());
    }
    active.cancel.hidden = active.cancel.disabled =
      pending?.panel !== active || cancelling;
    active.closing.hidden = pending === null || (pending.panel === active && !cancelling);
  }

  function clear(panel, notice) {
    if (panel.kind === "sessions") sessionFavorites?.hide();
    panel.cancelTree?.();
    panel.cancelTree = null;
    panel.cancelBackup?.();
    panel.cancelBackup = null;
    panel.logs = null;
    panel.copy?.clear();
    panel.result.replaceChildren();
    panel.notice.textContent = notice;
  }

  function abort() {
    pending?.controller.abort();
    sync();
  }

  const loopbackOffline = window.navigator?.onLine === false;
  const online = () => loopbackOffline || window.navigator?.onLine !== false;
  const pageVisible = () => !document.hidden && !mount.hidden && online();
  const followVisible = panel => active === panel && mount.contains(panel.root) &&
    pageVisible() && permits("logs") && ownsMount();

  function stopFollow(panel, notice = "") {
    if (panel?.follow) {
      window.clearTimeout(panel.follow.timer);
      panel.follow = null;
    }
    if (notice && panel?.followNotice) panel.followNotice.textContent = notice;
  }

  function visibilityChanged(event) {
    if (event.type === "offline") active?.copy?.disconnect();
    if (!pageVisible()) active?.cancelTree?.();
    if (!active?.followControl) return;
    if (!pageVisible() && (active.follow || (pending?.follow && pending.panel === active))) {
      stopFollow(active, "Follow stopped: Logs is hidden or the browser is offline.");
      if (pending?.panel === active) abort();
    }
    sync();
  }

  async function pollLogs(panel, follow) {
    if (panel.follow !== follow) return;
    if (!followVisible(panel) || !canFollow() || pending !== null) {
      stopFollow(panel, "Follow stopped: the approved Logs view is unavailable.");
    } else if (followUntil - window.performance.now() < readTimeout) {
      stopFollow(panel, "Follow stopped at this view’s time limit.");
    } else {
      const verified = await load(panel, "logs", follow);
      if (panel.follow === follow) {
        if (verified) follow.timer = window.setTimeout(() => void pollLogs(panel, follow), followDelay);
        else stopFollow(panel, "Follow stopped: no verified snapshot.");
      }
    }
    sync();
  }

  function renderLogs(panel) {
    if (active !== panel || panel.logs === null) return;
    const { entries, truncated, state } = panel.logs;
    const query = panel.filter.value.slice(0, filterLimit).toLowerCase();
    const rows = entries.filter(row => row.message.toLowerCase().includes(query))
      .map(row => [utc(row.timestamp), row.level, row.message]);
    panel.notice.textContent = state === "empty-or-unavailable"
      ? "No entries at this severity, or the selected source is unavailable."
      : `${rows.length} of ${entries.length} retained entries shown.` +
        (rows.length === 0 ? " No messages match the filter." : "") +
        (truncated ? " Earlier matching entries are not shown in this snapshot." : "");
    const view = rows.length ? table(document, "Workspace log entries",
      ["Time (UTC)", "Severity", "Message"], rows, { log: true }) : null;
    panel.result.replaceChildren(...(view ? [view] : []));
    panel.copy?.show(view, rows);
  }

  async function load(panel, kind, follow = null, page = null) {
    if (active !== panel || pending !== null || !mount.contains(panel.root) ||
        !permits(kind) || !ownsMount()) return;
    const query = { ...page, kind };
    if (kind === "logs") {
      query.source = panel.source.value;
      query.level = panel.level.value;
      if (!logSelection(query.source, query.level)) {
        clear(panel, "Choose an available log source and severity.");
        stopFollow(panel, "Follow stopped: select an available source and severity.");
        return;
      }
    }
    const controller = new AbortController();
    const ticket = { panel, controller, follow };
    pending = ticket;
    const copyWitness = panel.copy?.capture();
    if (follow === null) {
      clear(panel, kind === "measure" ? "Measuring workspace usage…" : "Reading workspace snapshot…");
    }
    sync();
    const current = () => pending === ticket && active === panel && !controller.signal.aborted &&
      mount.contains(panel.root) && ownsMount() && (kind !== "logs" ||
        (panel.source.value === query.source && panel.level.value === query.level));
    const eligible = follow === null ? undefined : () => followVisible(panel) && current();
    const display = () => current() && (follow === null || (panel.follow === follow && followVisible(panel)));
    try {
      const raw = await request(Object.freeze(query), { signal: controller.signal, eligible });
      if (!display()) return;
      if (kind === "logs") {
        const logs = checkedLogs(raw, query);
        if (!display()) return;
        // Replace, don't append overlapping snapshots. Identical real rows
        // within one snapshot are not deduplicated.
        if (follow === null || !sameLogs(panel.logs, logs)) {
          panel.logs = logs;
          renderLogs(panel);
        }
        panel.copy?.verified(copyWitness);
      } else {
        const shown = node => active === panel && panel.result.contains(node) &&
          mount.contains(panel.root) && ownsMount();
        const result = kind === "status" ? statusResult(document, raw) :
          kind === "sessions" ? sessions.renderSessions(document, raw, {
            actions: sessionActions,
            inspectTree: sessionTree,
            openBackup: sessionBackup,
            favorites: sessionFavorites,
            favoritesVisible: node => pageVisible() && shown(node),
            visible: shown,
            treeVisible: node => pageVisible() && shown(node),
            onTreeCancel: cancel => { panel.cancelTree = cancel; },
            onBackupCancel: cancel => { panel.cancelBackup = cancel; },
            openSession,
            navigate: next => void load(panel, "sessions", null, next),
          }) :
          table(document, "Workspace storage snapshot", ["Reading", "Value"],
            storageReadings(raw, { humanBytes }), { rowHeaders: true });
        if (!current()) return;
        panel.result.replaceChildren(result);
        panel.notice.textContent = kind === "measure" ? "Storage measurement returned. Unknown sizes have no verified reading."
          : "Snapshot returned.";
      }
      return true;
    } catch {
      if (current()) {
        if (follow === null || panel.follow === follow) {
          clear(panel, kind === "measure" ? "Storage measurement could not be verified."
            : kind === "sessions" ? "Workspace sessions could not be verified. No catalog is available."
              : "Workspace snapshot could not be verified.");
        }
        if (follow !== null) {
          stopFollow(panel, "Follow stopped: the snapshot could not be verified. No automatic retry.");
        }
      }
    } finally {
      pending = null;
      if (active === panel && !controller.signal.aborted && kind === "logs" &&
          (panel.source.value !== query.source || panel.level.value !== query.level)) {
        clear(panel, "Log selection changed. Refresh to read the selected source.");
      }
      sync();
    }
  }

  document.addEventListener?.("visibilitychange", visibilityChanged);
  window.addEventListener?.("offline", visibilityChanged);
  window.addEventListener?.("online", visibilityChanged);

  function build(kind) {
    const root = element(document, "section");
    const head = element(document, "header", "workspace-manager-view-head");
    head.append(element(document, "h2", "", title(kind)));
    const card = element(document, "div", "workspace-manager-card");
    const toolbar = element(document, "div", "workspace-manager-toolbar");
    const notice = element(document, "p", "", "No snapshot requested.");
    notice.setAttribute("role", "status");
    const closing = element(document, "p", "", "Waiting for the previous request to close.");
    closing.hidden = true;
    const result = element(document, "div");
    const panel = { kind, root, notice, result, closing, requests: [], logs: null };
    if (kind === "logs") {
      const [sourceField, source] = selectField(document, "Log source", sources, "activity");
      const [levelField, level] = selectField(document, "Minimum severity", levels, "debug");
      const filterField = element(document, "label", "workspace-manager-field");
      const filter = element(document, "input");
      filter.type = "search";
      filter.maxLength = filterLimit;
      filter.autocomplete = "off";
      filterField.append(element(document, "span", "", "Filter messages (literal text)"), filter);
      const clearFilter = button(document, "Clear filter");
      clearFilter.addEventListener("click", () => {
        if (active !== panel) return;
        filter.value = "";
        renderLogs(panel);
        filter.focus();
      });
      const changed = () => {
        if (active !== panel) return;
        if (panel.follow || (pending?.panel === panel && pending.follow)) {
          stopFollow(panel, "Follow stopped: the log selection changed.");
        }
        clear(panel, "Log selection changed. Refresh to read the selected source.");
        if (pending?.panel === panel) abort();
        sync();
      };
      source.addEventListener("change", changed);
      level.addEventListener("change", changed);
      filter.addEventListener("input", () => renderLogs(panel));
      Object.assign(panel, { source, level, filter });
      toolbar.append(sourceField, levelField, filterField, clearFilter);
      if (permits("logs")) {
        panel.copy = mountLogsCopy(window, toolbar, panel, () => followVisible(panel),
          () => canFollow() && window.performance.now() < followUntil);
        const followControl = button(document, "Follow logs");
        const followNotice = element(document, "p", "", "Follow is off.");
        followNotice.setAttribute("role", "status");
        Object.assign(panel, { followControl, followNotice, follow: null });
        followControl.addEventListener("click", event => {
          if (!event.isTrusted || followControl.disabled || !followVisible(panel)) return;
          if (panel.follow) {
            // A paused, already admitted exchange may settle while visible.
            // Aborting it would fence the whole original read adapter.
            stopFollow(panel, "Follow paused. No new snapshots will be requested.");
            sync();
          } else if (pending === null) {
            const follow = panel.follow = { timer: null };
            if (panel.logs === null) panel.notice.textContent = "No verified snapshot displayed.";
            followNotice.textContent = "Following retained workspace log snapshots.";
            void pollLogs(panel, follow);
          }
        });
        toolbar.append(followControl);
      }
    }
    const action = (label, queryKind) => {
      if (!permits(queryKind)) return;
      const control = button(document, label);
      control.addEventListener("click", event => {
        if (event.isTrusted === true && !control.disabled) void load(panel, queryKind);
      });
      panel.requests.push(control);
      toolbar.append(control);
    };
    action(kind === "logs" ? "Refresh logs" : `Refresh ${kind}`, kind);
    if (kind === "storage") action("Measure usage", "measure");
    const cancel = button(document, "Cancel request");
    cancel.addEventListener("click", () => {
      if (active !== panel || pending?.panel !== panel || cancel.disabled) return;
      if (pending.follow) stopFollow(panel, "Follow stopped: the read was cancelled.");
      clear(panel, "Request cancelled in this view.");
      abort();
    });
    panel.cancel = cancel;
    toolbar.append(cancel);
    card.append(toolbar);
    if (kind === "storage" && permits("storage") && permits("measure")) {
      card.append(element(document, "p", "",
        "Refresh reads inventory without a size scan. Measure usage separately to check available sizes."));
    }
    card.append(notice, closing);
    if (panel.followNotice) card.append(panel.followNotice);
    card.append(result);
    root.append(head, card);
    return panel;
  }

  function show(kind) {
    if (kind !== null && !panelKinds.includes(kind)) throw new TypeError("Unknown manager read panel.");
    if (kind === "sessions" && !sessions) throw new TypeError("Sessions are unavailable.");
    if (destroyed || (active !== null && active.kind === kind)) return;
    if (active?.kind === "sessions") sessionFavorites?.hide();
    active?.cancelTree?.();
    active?.cancelBackup?.();
    stopFollow(active);
    active = kind === null ? null : build(kind);
    if (active === null) mount.replaceChildren();
    else mount.replaceChildren(active.root);
    abort();
  }

  const cancelTree = () => {
    active?.cancelTree?.();
    active?.cancelBackup?.();
  };

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    sessionFavorites?.close();
    cancelTree();
    stopFollow(active);
    document.removeEventListener?.("visibilitychange", visibilityChanged);
    window.removeEventListener?.("offline", visibilityChanged);
    window.removeEventListener?.("online", visibilityChanged);
    active = null;
    mount.replaceChildren();
    abort();
  }

  return Object.freeze({ show, destroy, cancelTree });
}

function decodeWord(window, value) {
  if (!fullMatch(word32, value)) throw new TypeError();
  return Uint8Array.from(window.atob(value.replaceAll("-", "+").replaceAll("_", "/") + "="),
    byte => byte.charCodeAt(0));
}

function encodeWord(window, bytes) {
  return window.btoa(String.fromCharCode(...bytes)).replaceAll("+", "-")
    .replaceAll("/", "_").replace(/=$/u, "");
}

function transcript(domain, bytes) {
  const prefix = new TextEncoder().encode(domain);
  const input = new Uint8Array(prefix.length + bytes.length);
  input.set(prefix);
  input.set(bytes, prefix.length);
  return input;
}

async function responseBytes(response, url, type, limit, check) {
  check();
  const { headers } = response;
  const length = headers.get("content-length");
  const size = Number(length);
  if (response.status !== 200 || response.type !== "basic" ||
      response.redirected || response.url !== url ||
      headers.get("content-type") !== type || headers.get("cache-control") !== "no-store" ||
      headers.has("content-encoding") || (type === "application/json" &&
        headers.get("x-content-type-options") !== "nosniff") ||
      !Number.isSafeInteger(size) || size <= 0 || size > limit || String(size) !== length ||
      (type === "text/plain" && size !== 43) || response.body === null) throw new TypeError();
  const result = new Uint8Array(size);
  const reader = response.body.getReader();
  let offset = 0;
  let ended = false;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      check();
      if (done) {
        ended = true;
        if (offset !== size) throw new TypeError();
        return result;
      }
      if (!value.byteLength || value.byteLength > size - offset) throw new TypeError();
      result.set(value, offset);
      offset += value.byteLength;
    }
  } finally {
    if (!ended) void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

// Shared by the original manager bootstrap; this is a public slot, not a key.
export async function readManagerEnrollmentSlot(response, url, check) {
  const bytes = await responseBytes(response, url, "text/plain", 43, check);
  const slot = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  if (!fullMatch(word32, slot)) throw new TypeError();
  return slot;
}

function operationToken(query) {
  const { kind } = query;
  if (!Object.hasOwn(operations, kind)) throw new TypeError();
  if (kind === "logs") {
    const { source, level } = fields(query, ["kind", "source", "level"]);
    if (!logSelection(source, level)) throw new TypeError();
    return `logs/${source}/${level}`;
  }
  if (kind === "sessions" && Object.hasOwn(query, "direction")) {
    const { direction, view, position, total } = fields(query, ["kind", "direction", "view", "position", "total"]);
    if (!["older", "newer"].includes(direction) || !fullMatch(word32, view) ||
        !Number.isSafeInteger(position) || !Number.isSafeInteger(total)) throw new TypeError();
    return `sessions/${direction}`;
  }
  fields(query, ["kind"]);
  return kind;
}

function checkedCapabilities(capabilities) {
  const supported = Object.values(operations).map(operation => operation.capability);
  if (!Array.isArray(capabilities) || capabilities.length === 0 || capabilities.length > supported.length) {
    throw new TypeError();
  }
  const approved = new Set(capabilities);
  if (approved.size !== capabilities.length || [...approved].some(value => !supported.includes(value))) {
    throw new TypeError();
  }
  return approved;
}

async function mountApprovedReads(mount, {
  enrollmentKey, slot, permits, first, unavailable, presentApproval = false, actionsMount = null,
  terminalOptions = null, openSession = null,
}) {
  const document = mount?.ownerDocument;
  const window = document?.defaultView;
  const origin = window?.location?.origin;
  const parent = mount?.parentNode;
  const location = `${origin}/studio`;
  const serviceWorker = window?.navigator?.serviceWorker;
  let closed = false;
  const currentDocument = () => !closed && window.document === document && window.top === window &&
    window.location.href === location && mount.ownerDocument === document &&
    mount.isConnected && mount.parentNode === parent && !serviceWorker?.controller &&
    (actionsMount === null || (actionsMount.isConnected && actionsMount.parentNode === parent));
  if (window?.isSecureContext !== true || !fullMatch(managerOrigin, origin) ||
      !currentDocument() || !parent || mount.localName !== "div" || mount.hasChildNodes() ||
      (actionsMount !== null && (actionsMount === mount || actionsMount.localName !== "div" ||
        !actionsMount.hidden || actionsMount.hasChildNodes())) ||
      (terminalOptions !== null && (!presentApproval || terminalOptions.mount === mount ||
        terminalOptions.mount === actionsMount || terminalOptions.mount?.localName !== "div" ||
        terminalOptions.mount.parentNode !== parent || !terminalOptions.mount.hidden ||
        terminalOptions.mount.hasChildNodes() ||
        !fullMatch(/^ses[A-Za-z0-9_-]{1,125}$/u, terminalOptions.session) ||
        typeof terminalOptions.attach !== "function" || typeof terminalOptions.current !== "function")) ||
      mounted.has(mount) || typeof window.CryptoKey !== "function" ||
      !(enrollmentKey instanceof window.CryptoKey) || enrollmentKey.extractable ||
      enrollmentKey.type !== "secret" || enrollmentKey.algorithm.name !== "HMAC" ||
      enrollmentKey.algorithm.hash.name !== "SHA-256" || enrollmentKey.algorithm.length !== 256 ||
      enrollmentKey.usages.length !== 1 || enrollmentKey.usages[0] !== "sign") throw unavailable();

  const subtle = window.crypto.subtle;
  const fetch = window.fetch.bind(window);
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  let readKey = null, pending = null, panel = null, workspace = null, terminal = null;
  let approved = null;
  let sessions, sessionFavorites, sessionBackup;
  const allows = kind => presentApproval
    ? approved?.has(operations[kind]?.capability) === true : permits(kind);
  const canShow = kind => allows(kind) || (kind === "storage" && allows("measure"));
  function revoke() {
    readKey = null;
    sessionFavorites?.close();
    pending?.abort();
    panel?.cancelTree();
    terminal?.destroy();
    terminal = null;
  }
  function destroy() {
    closed = true;
    revoke();
    panel?.destroy();
    workspace?.destroy();
    sessionBackup?.destroy();
    if (actionsMount) actionsMount.hidden = true;
    window.removeEventListener("pagehide", destroy);
    serviceWorker?.removeEventListener("controllerchange", destroy);
  }

  const liveMode = actionsMount?.dataset?.liveOperations === "true";

  async function verifiedResult(token, limit, project, {
    signal, approval = false, eligible = () => true, priorView = null,
  } = {}) {
    if (!readKey || !currentDocument() || pending || signal?.aborted || !eligible()) {
      throw unavailable();
    }
    const controller = new AbortController();
    pending = controller;
    const timeoutMs = liveMode ? (token === "measure" ? 45000 : 20000) : readTimeout;
    const deadline = window.performance.now() + timeoutMs;
    const abortOnly = () => {
      if (pending === controller) pending = null;
      controller.abort();
    };
    const onStop = liveMode ? abortOnly : revoke;
    const timeout = window.setTimeout(onStop, timeoutMs);
    signal?.addEventListener("abort", onStop, { once: true });
    const check = () => {
      if (!readKey || pending !== controller || controller.signal.aborted ||
          signal?.aborted || !currentDocument() || !eligible() || window.performance.now() >= deadline) {
        throw unavailable();
      }
    };
    async function post(url, body) {
      check();
      return fetch(url, {
        method: "POST", mode: "same-origin", credentials: "omit", redirect: "error",
        // A no-referrer same-origin POST can serialize its Origin as "null".
        cache: "no-store", referrerPolicy: "origin", signal: controller.signal,
        ...(body === undefined ? {} : { body, headers: { "Content-Type": formType } }),
      });
    }
    try {
      const challengeURL = origin + readChallenge + token; // Never resolve against a base URL.
      let offered;
      try { offered = await post(challengeURL); }
      catch (error) {
        check();
        if (approval) return null; // No response before approval; no automatic retry.
        throw error;
      }
      const challenge = await readManagerEnrollmentSlot(offered, challengeURL, check);
      check();
      const nonce = decodeWord(window, challenge);
      const binding = priorView === null ? nonce
        : new Uint8Array([...nonce, ...decodeWord(window, priorView)]);
      const proof = new Uint8Array(await subtle.sign("HMAC", readKey,
        transcript(`oc-box/studio-manager/read-proof/v1\0${token}\0`, binding)));
      const body = `challenge=${challenge}&proof=${encodeWord(window, proof)}`;
      const url = origin + readConfirm + token;
      const raw = JSON.parse(decoder.decode(await responseBytes(
        await post(url, body), url, "application/json", limit, check)));
      const result = project(raw, challenge);
      check();
      return result;
    } catch {
      // In live Studio, keep other tabs alive when a single read fails/cancels.
      if (!liveMode) revoke();
      throw unavailable();
    } finally {
      window.clearTimeout(timeout);
      signal?.removeEventListener("abort", onStop);
      if (pending === controller) pending = null;
    }
  }

  async function request(query, { signal, eligible }) {
    if (!allows(query.kind)) throw unavailable();
    const priorView = query.kind === "sessions" && query.direction ? query.view : null;
    return verifiedResult(operationToken(query), operations[query.kind].limit, (raw, challenge) => {
      if (query.kind === "status") statusReadings(raw);
      else if (query.kind === "sessions") {
        const checked = sessions.checkedSessions(raw);
        if (checked.archiveReview && checked.archiveReview !== challenge) throw unavailable();
        if (checked.treeReview && checked.treeReview !== challenge) throw unavailable();
        if (checked.page) {
          const expected = priorView === null ? 0
            : query.position + (query.direction === "older" ? 1 : -1);
          if (checked.page.view !== challenge || checked.page.position !== expected ||
              (priorView !== null && checked.page.total !== query.total)) throw unavailable();
        } else if (priorView !== null) throw unavailable();
      }
      else if (query.kind === "logs") checkedLogs(raw, query);
      else storageReadings(raw);
      return raw;
    }, { signal, eligible, priorView });
  }

  async function checkApproval() {
    if (!presentApproval || approved !== null) return null;
    const result = await verifiedResult("approval", 128, raw => {
      const offered = raw && Object.hasOwn(raw, "workspaceActions");
      const row = fields(raw, offered ? ["capabilities", "workspaceActions"] : ["capabilities"]);
      if (offered && row.workspaceActions !== true) throw unavailable();
      const capabilities = checkedCapabilities(row.capabilities);
      if (offered && !capabilities.has("storage")) throw unavailable();
      return { capabilities, proposals: Boolean(offered) };
    }, { approval: true });
    if (result === null || !currentDocument() || !readKey) return null;
    approved = result.capabilities;
    if (result.proposals && actionsMount) {
      workspace = await mountWorkspaceProposals(actionsMount, window, readKey,
        () => readKey !== null && currentDocument(), currentDocument);
    }
    if (terminalOptions && approved.has("sessions") && currentDocument()) {
      const { mount: terminalMount, session, attach, current } = terminalOptions;
      const root = new TextEncoder().encode(session);
      const alive = () => readKey !== null && currentDocument() && current() &&
        terminalMount.parentNode === parent;
      terminal = attach(terminalMount, {
        current: alive,
        async sign(nonce) {
          if (!alive() || (nonce !== undefined &&
              (!(nonce instanceof Uint8Array) || nonce.length !== 32))) throw unavailable();
          const currentSid = document.getElementById?.("studio-chat-choice")?.dataset?.session || session;
          const sidBytes = currentSid === session ? root : new TextEncoder().encode(currentSid);
          const input = nonce === undefined
            ? transcript("oc-box/studio-manager/terminal-challenge/v1\0", new Uint8Array())
            : transcript("oc-box/studio-manager/terminal-selection/v1\0", new Uint8Array([...nonce, ...sidBytes]));
          const proof = await subtle.sign("HMAC", readKey, input);
          if (!alive()) throw unavailable();
          return new Uint8Array(proof);
        },
      });
    }
    return Object.freeze([...panelKinds.filter(canShow), ...(workspace ? ["backups"] : []),
      ...(terminal ? ["terminals"] : [])]);
  }

  window.addEventListener("pagehide", destroy, { once: true });
  serviceWorker?.addEventListener("controllerchange", destroy, { once: true });
  try {
    if (presentApproval || permits("sessions")) sessions = await import("./web_manager_session_panel.mjs");
    if (!currentDocument()) throw unavailable();
    if (presentApproval) sessionFavorites = sessions.createSessionFavorites(window, currentDocument);
    const derived = new Uint8Array(await subtle.sign("HMAC", enrollmentKey,
      transcript("oc-box/studio-manager/read-key/v1\0", decodeWord(window, slot))));
    enrollmentKey = null;
    try {
      if (!currentDocument()) throw unavailable();
      readKey = await subtle.importKey("raw", derived, hmac256, false, ["sign"]);
    } finally { derived.fill(0); }
    if (!currentDocument()) throw unavailable();
    sessionBackup = sessions?.prepareSessionBackup(window, () => readKey, currentDocument, actionsMount);
    panel = createManagerReadPanels(mount, {
      request,
      sessions,
      sessionFavorites,
      sessionActions: sessions ? await sessions.prepareSessionArchive(window, readKey,
        () => readKey !== null && currentDocument()) : null,
      sessionTree: sessions ? await sessions.prepareSessionTreeInspection(window, readKey,
        () => readKey !== null && currentDocument()) : null,
      sessionBackup: sessionBackup?.open,
      openSession: liveMode ? openSession : null,
      humanBytes: !presentApproval || liveMode,
      permits: allows,
      canFollow: () => readKey !== null,
      ownsMount() {
        if (currentDocument()) return true;
        destroy();
        return false;
      },
    });
    panel.show(first); // Rendering alone never requests a challenge.
  } catch {
    destroy();
    throw unavailable();
  }
  function show(kind) {
    if (!currentDocument()) return;
    terminal?.show(kind === "terminals");
    const hideRead = presentApproval && !canShow(kind);
    panel.show(hideRead ? null : kind);
    mount.hidden = hideRead;
    if (workspace) {
      const target = kind === "backups" || kind === "storage" ? kind : null;
      workspace.show(target);
      actionsMount.hidden = target === null;
    }
  }
  return Object.freeze({
    show,
    hide() { show(null); },
    destroy,
    checkApproval,
  });
}

/**
 * Trusted, unserved manager bootstrap only. Use the same non-extractable
 * enrollment key and canonical slot from this document's one-use launch; the
 * caller drops the enrollment key after deriving its separate subkeys. This
 * exposes no signer or request method and does not attest or touch an iframe.
 * The server independently admits the original document and foreground review.
 */
export async function mountApprovedManagerStatus(mount, { enrollmentKey, slot } = {}) {
  const reader = await mountApprovedReads(mount, {
    enrollmentKey, slot, permits: kind => kind === "status", first: "status",
    unavailable: () => new TypeError("Approved workspace Status is not available."),
  });
  return Object.freeze({
    show() { reader.show("status"); },
    hide: reader.hide,
    destroy: reader.destroy,
  });
}

/**
 * Trusted, unserved workspace panel composition. `capabilities` is the closed
 * list from this launch's foreground approval, not a caller-supplied grant or
 * a browser request field. It limits local controls and signing; the host
 * still verifies every proof and operation independently.
 */
export async function mountApprovedManagerWorkspaceReads(mount, { enrollmentKey, slot, capabilities } = {}) {
  const unavailable = () => new TypeError("Approved workspace reads are not available.");
  let approved;
  try { approved = checkedCapabilities(capabilities); } catch { throw unavailable(); }
  const permits = kind => Object.hasOwn(operations, kind) && approved.has(operations[kind].capability);
  const canShow = kind => permits(kind) || (kind === "storage" && permits("measure"));
  const reader = await mountApprovedReads(mount, {
    enrollmentKey, slot, permits, first: panelKinds.find(canShow), unavailable,
  });
  return Object.freeze({
    show(kind) {
      if (kind !== null && !panelKinds.includes(kind)) throw new TypeError("Unknown manager read panel.");
      reader.show(canShow(kind) ? kind : null);
    },
    hide: reader.hide,
    destroy: reader.destroy,
  });
}

/** The original bootstrap retains this reader privately until host review. */
export function prepareManagerWorkspaceApproval(mount, { enrollmentKey, slot, actionsMount, terminalOptions, openSession } = {}) {
  return mountApprovedReads(mount, {
    enrollmentKey, slot, first: null, presentApproval: true, actionsMount, terminalOptions, openSession,
    unavailable: () => new TypeError("Approved workspace reads are not available."),
  });
}

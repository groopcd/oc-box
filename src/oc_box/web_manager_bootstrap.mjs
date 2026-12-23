import { mountOrchestrator } from "./web_manager_orch_panels.mjs";
import { mountFactoryModelCatalog, prepareManagerWorkspaceApproval, readManagerEnrollmentSlot } from "./web_manager_read_panels.mjs";

const launch = document.getElementById("studio-launch");
const status = document.getElementById("studio-status");
const frameHost = document.getElementById("studio-frame");
const approval = document.getElementById("studio-approval-check");
const tabs = document.getElementById("studio-approved-panels");
const settingsMount = document.getElementById("studio-settings");
const actionsMount = document.getElementById("studio-workspace-actions");
const terminalMount = document.getElementById("studio-terminal");
const chatChoice = document.getElementById("studio-chat-choice");
const captions = Object.freeze({
  status: "Status", sessions: "Sessions", logs: "Logs", storage: "Storage", backups: "Backup/Restore",
  terminals: "Terminals",
});
const manager = /^(https?):\/\/manager\.([0-9a-f]{32})\.localhost:[1-9][0-9]{0,4}$/u;
const native = /^(https?):\/\/native\.([0-9a-f]{32})\.localhost:[1-9][0-9]{0,4}$/u;
const word32 = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/u;
const encode = bytes => btoa(String.fromCharCode(...bytes)).replaceAll("+", "-")
  .replaceAll("/", "_").replace(/=$/u, "");
const decode = word => Uint8Array.from(atob(word.replaceAll("-", "+").replaceAll("_", "/") + "="),
  byte => byte.charCodeAt(0));
const hmac256 = { name: "HMAC", hash: "SHA-256" };
function concatBytes(...parts) {
  let total = 0;
  for (const part of parts) total += part.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}
const sign = async (key, domain, ...parts) => new Uint8Array(await crypto.subtle.sign("HMAC", key,
  concatBytes(new TextEncoder().encode(domain), ...parts)));

function once(target, name, accept, signal) {
  return new Promise((resolve, reject) => {
    function clean() {
      target.removeEventListener(name, hear);
      signal.removeEventListener("abort", cancel);
    }
    function cancel() { clean(); reject(new TypeError()); }
    function hear(event) {
      if (event.isTrusted && accept(event)) {
        clean();
        resolve(event);
      }
    }
    if (signal.aborted) return cancel();
    target.addEventListener(name, hear);
    signal.addEventListener("abort", cancel, { once: true });
  });
}

function offerApprovedPanels(view, currentPage, settingsView, onApproved, autoActivate = false, onPanelsReady = null, onPanelChange = null) {
  function retire() {
    onApproved = null;
    view.destroy();
    if (settingsView) {
      settingsView.destroy();
      settingsMount.hidden = true;
    }
    approval.hidden = tabs.hidden = status.hidden = true;
  }
  window.addEventListener("pagehide", retire, { once: true });
  async function discover() {
    if (approval.disabled || !currentPage()) return;
    approval.disabled = true;
    try {
      let panels = await view.checkApproval();
      if (autoActivate && !panels) {
        for (let attempt = 0; attempt < 30 && !panels && currentPage(); attempt += 1) {
          await new Promise(resolve => setTimeout(resolve, 100));
          if (!currentPage()) return;
          panels = await view.checkApproval();
        }
      }
      if (!currentPage()) return;
      if (!panels) {
        approval.hidden = false;
        launch.textContent = "No approved panels are available yet. Check the launcher terminal before trying again.";
        return;
      }
      const activate = onApproved;
      onApproved = null;
      activate?.();
      const selectTab = active => {
        for (const tab of tabs.querySelectorAll("button")) {
          tab.setAttribute("aria-selected", String(tab === active));
        }
      };
      const navActions = [];
      const controls = panels.map(kind => {
        const button = document.createElement("button");
        button.type = "button";
        button.textContent = captions[kind];
        const activatePanel = () => {
          if (!currentPage()) return;
          selectTab(button);
          if (settingsView) {
            settingsView.hide();
            settingsMount.hidden = true;
          }
          const handled = onPanelChange?.(kind) === true;
          if (handled) {
            view.hide();
            status.hidden = true;
          } else {
            status.hidden = kind === "terminals" || kind === "backups";
            view.show(kind);
          }
        };
        button.addEventListener("click", selected => {
          if (!selected.isTrusted) return;
          activatePanel();
        });
        navActions.push({ kind, label: captions[kind], button, activate: activatePanel });
        return button;
      });
      if (onPanelChange?.(panels[0]) === true) {
        status.hidden = true;
      } else {
        view.show(panels[0]);
        status.hidden = false;
      }
      tabs.replaceChildren(...controls);
      if (controls[0]) selectTab(controls[0]);
      tabs.hidden = false;
      approval.hidden = true;
      launch.textContent = "Approved workspace reads are available.";
      // This separate, signed check is attempted only from this gesture or auto-activation.
      // Failure cannot reveal Settings or disturb the approved read panels.
      if (settingsView && await settingsView.checkAvailability() && currentPage()) {
        const button = document.createElement("button");
        button.type = "button";
        button.textContent = "Settings";
        button.setAttribute("aria-selected", "false");
        const activateSettings = () => {
          if (!currentPage()) return;
          selectTab(button);
          view.hide();
          status.hidden = true;
          if (onPanelChange?.("settings") === true) {
            settingsView.hide();
            settingsMount.hidden = true;
          } else if (settingsView.show()) {
            settingsMount.hidden = false;
          }
        };
        button.addEventListener("click", selected => {
          if (!selected.isTrusted) return;
          activateSettings();
        });
        navActions.push({ kind: "settings", label: "Settings", button, activate: activateSettings });
        tabs.append(button);
      }
      onPanelsReady?.(navActions);
    } catch { retire(); }
    finally { approval.disabled = false; }
  }
  approval.addEventListener("click", event => {
    if (!event.isTrusted || approval.hidden || approval.disabled || !currentPage()) return;
    void discover();
  });
  if (autoActivate) {
    void discover();
  } else {
    approval.hidden = false;
  }
}

const turnNotices = Object.freeze({
  none: "",
  pending: "Native turn pending.",
  unconfirmed: "Native turn outcome unconfirmed.",
  verified: "Native turn verified.",
});

// Full Studio reads are independently admitted by the same signed endpoint.
// Restricted views and operations that change state keep the ordered slot.
const liveReadKinds = new Set([1, 5, 6, 10, 12, 17, 19, 20, 22, 23, 24]);
const sessionReadKinds = new Set([1, 10, 12, 17, 19]);
const changesSelection = kind => kind === 4 || kind === 13 || kind === 14;

function mountFactoryView({ document, main, runLive, alive, listenerOptions, showChat, openLayout, canOpen }) {
  const nav = document.getElementById("studio-factory-tabs");
  const panel = document.getElementById("studio-factory");
  const mastheadEnd = main.querySelector("#studio-masthead .studio-top-end");
  if (!nav || !panel || !mastheadEnd) return null;
  mastheadEnd.prepend(nav);
  const [chatTab, factoryTab] = nav.querySelectorAll("button");
  const queue = panel.querySelector("[data-factory-queue]");
  const pause = panel.querySelector("[data-factory-pause]");
  const classic = panel.querySelector("[data-factory-classic]");
  const workflows = panel.querySelector("[data-factory-workflows]");
  const configure = panel.querySelector("[data-factory-configure]");
  const start = panel.querySelector("[data-factory-start]");
  const implementationForm = panel.querySelector("[data-factory-implementation]");
  const implementationStatus = panel.querySelector("[data-factory-implementation-status]");
  const implementationAck = panel.querySelector("[data-factory-implementation-ack]");
  const feedback = panel.querySelector("[data-factory-feedback]");
  const startReceipt = panel.querySelector("[data-factory-start-receipt]");
  const startInputs = startReceipt.querySelector("[data-factory-start-inputs]");
  const verifyStart = startReceipt.querySelector("button");
  const runsTitle = panel.querySelector("[data-factory-runs-title]");
  const runs = panel.querySelector("[data-factory-runs]");
  const findings = panel.querySelector("[data-factory-finding]");
  const findingsTitle = findings.querySelector("h3");
  const findingsStatus = findings.querySelector("[data-factory-finding-status]");
  const findingsText = findings.querySelector("[data-factory-finding-text]");
  const findingsOpen = findings.querySelector("[data-factory-finding-open]");
  const findingsOpenStatus = findings.querySelector("[data-factory-finding-open-status]");
  const win = document.defaultView;
  let snapshot = null, timer = null, epoch = 0;
  let reading = false, writing = false, needsRefresh = true;
  let runsKey = null;
  let reviewModels = {};
  let selected = null, focusSelection = false;
  let finding = null;
  let pendingStart = null;
  let unconfirmedImplementation = null;
  // Typed input survives hiding and outages; another workspace or teardown clears it.
  let formsWorkspace = null;
  let outcome = null;
  const catalog = mountFactoryModelCatalog(panel, runLive, updateControls, listenerOptions);
  const orchestrator = mountOrchestrator({
    document, panel, tab: factoryTab, runLive, alive, listenerOptions,
  });

  const online = () => alive() && !document.hidden && win.navigator.onLine !== false;
  const watching = () => online() && !panel.hidden;
  const visible = () => watching() && snapshot !== null;
  const has = action => snapshot?.capabilities.includes(action) === true;
  const mayWrite = action => visible() && !writing && !needsRefresh && has(action);
  const startAction = () => has("start_workflow") ? "start_workflow" : "start_review";
  const reviewChoice = () => has("model_catalog") ? catalog.modelsFor(start) :
    reviewModels.coder && reviewModels.reviewer ? reviewModels : null;
  const runID = id => typeof id === "string" && /^F-[0-9a-f]{16}$/u.exec(id)?.[0] === id;
  const sameScope = target => target && snapshot?.workspace_id === target.workspace_id &&
    snapshot.generation === target.generation;
  const selectedID = () => sameScope(selected) ? selected.run_id : null;
  const implementationWorkflow = "python-implementation";
  const implementationReviews = ["reviewer", "independent_reviewer"];
  const reviewRole = (run, role) => run.workflow === "diff-review" ? ["coder", "reviewer"].includes(role) :
    run.workflow === implementationWorkflow && run.workflow_version === 1 && implementationReviews.includes(role);
  const canReadFinding = (run, step) => has("finding_target") && runID(run.id) &&
    reviewRole(run, step.id) && step.state === "complete" && step.model &&
    /^ses[A-Za-z0-9_-]{1,125}$/u.exec(step.session_id)?.[0] === step.session_id;
  const queueAction = () => snapshot?.paused ? "resume_queue" : "pause_queue";
  const canCancel = run => run.id && !run.cancel_requested && (["queued", "running"].includes(run.state) ||
    (run.workflow === implementationWorkflow && run.state === "awaiting_approval"));
  const canReconcile = run => !["patch-proposal", implementationWorkflow].includes(run.workflow) && run.id &&
    !run.cancel_requested && run.state === "uncertain" &&
    run.steps.some(step => ["submitting", "running", "uncertain"].includes(step.state));
  const runActions = [
    ["cancel_run", "Cancel run", canCancel],
    ["reconcile_run", "Check outcome", canReconcile],
  ];
  const reasons = {
    admission: "Native review could not be admitted.",
    capture: "The pinned diff could not be captured.",
    interrupted: "The worker was interrupted.",
    outcome: "The native session did not confirm the review outcome.",
    deadline: "The worker reached its review deadline.",
  };
  const implementationReasons = {
    admission: "Implementation stage could not be submitted.",
    capture: "Pinned source could not be read.",
    interrupted: "Implementation was interrupted.",
    outcome: "Implementation result could not be verified.",
    deadline: "Implementation exceeded its deadline.",
    candidate: "Candidate could not be validated.",
    artifact: "Sealed candidate is unavailable.",
    test: "Isolated tests did not pass.",
  };
  const accepted = {
    start_review: "Review queued. The steps show when the worker starts.",
    start_workflow: "Review queued. The steps show when the worker starts.",
    verify_workflow_start: "Review start verified.",
    start_implementation: "Python implementation queued.",
    configure_review: "Review models saved.",
    pause_queue: "Queue paused.",
    resume_queue: "Queue resumed.",
    cancel_run: "Cancellation requested. Check the run state for confirmation.",
    reconcile_run: "Outcome check requested. Check the run state for the result.",
  };
  const refusedStarts = {
    busy: "The Factory queue is full.",
    "models-required": "Choose a provider/model for each Factory role first.",
    "models-changed": "The Factory models changed. Review the current choices before queuing again.",
    "implementation-models-required": "Choose a provider/model for implementation and each review role.",
    "model-catalog-unavailable": "Factory could not verify the current model catalog.",
    "model-unavailable": "A selected model is no longer available. Review your model choices.",
    "implementation-invalid": "Provide a full commit ID, a relative Python file path, a bounded goal, and a trusted local image ID.",
    refused: "Factory refused this action.",
    "request-conflict": "Factory has a receipt for different inputs. Check the latest runs.",
    "receipt-expired": "Factory no longer has the start receipt. Check the latest runs.",
    "receipt-capacity": "Factory cannot retain another start receipt. Check the latest runs.",
  };
  const stageStates = {
    queued: "Queued", creating: "Creating session", submitting: "Submitting", running: "Running",
    complete: "Complete", failed: "Failed", cancelled: "Cancelled", uncertain: "Uncertain", blocked: "Blocked",
    awaiting_approval: "Awaiting host approval",
  };
  const stageOutcomes = { accepted: "Accepted", changes_requested: "Changes requested", passed: "Passed" };
  const modelInputs = [configure.elements.coder, configure.elements.reviewer];

  function element(tag, text) {
    const node = document.createElement(tag);
    if (text) node.textContent = text;
    return node;
  }

  function appendProposalDetails(card, run) {
    const path = typeof run.path === "string" && run.path.length <= 256 ? run.path : "";
    const digest = typeof run.digest === "string" && run.digest.length === 64 &&
      /^[0-9a-f]{64}$/u.test(run.digest) ? run.digest : "";
    const image = typeof run.test_image === "string" && run.test_image.length === 71 &&
      /^sha256:[0-9a-f]{64}$/u.test(run.test_image) ? run.test_image : "";
    const result = ["queued", "running", "passed", "failed", "unverified", "cancelled"].includes(run.test_result)
      ? run.test_result : "";
    card.append(element("p", `Path: ${path || "Not available"}`));
    card.append(element("p", `Bound candidate digest: ${digest || "Not available"}`));
    card.append(element("p", `Isolated test: ${result || "Not available"}`));
    card.append(element("p", `Test image: ${image || "Not available"}`));
    if (!runID(run.id)) return;
    const implementation = run.workflow === implementationWorkflow;
    if (implementation) {
      const stages = new Map(run.stages?.map(stage => [stage.id, stage]));
      const verified = ["plan", "implement", ...implementationReviews, "test"].every(id => stages.get(id)?.state === "complete") &&
        implementationReviews.every(role => stages.get(role)?.outcome === "accepted") && stages.get("test")?.outcome === "passed";
      if (!digest || !image || !verified || result !== "passed" ||
          !["awaiting_approval", "approved"].includes(run.state) ||
          stages.get("approve")?.state !== (run.state === "approved" ? "complete" : "awaiting_approval")) return;
    } else if (run.state === "uncertain") {
      card.append(element("p", `To retire the record from the host: oc-box factory retire-edit ${run.id}`));
    }
    if (run.patch_available === true) {
      card.append(element("p", `From the project directory on the host: oc-box factory inspect-edit ${run.id}`));
      if (!implementation && digest && ["awaiting_test", "test_failed"].includes(run.state)) {
        card.append(element("p", `From the project directory on the host: oc-box factory test-edit ${run.id} --digest ${digest} --image sha256:IMAGE_ID`));
      }
      if (digest && run.state === "awaiting_approval" && result === "passed") {
        card.append(element("p", "The test result is self-reported by the test suite. Read the patch before approving."));
        card.append(element("p", `After review: oc-box factory approve-edit ${run.id} --digest ${digest}`));
      }
    }
  }

  function clearFindings() {
    finding = null;
    findings.hidden = findingsText.hidden = findingsOpen.hidden = true;
    findingsOpen.disabled = false;
    findingsTitle.textContent = findingsStatus.textContent = findingsText.textContent = "";
    findingsOpenStatus.textContent = "";
  }

  function appendRunSteps(card, run) {
    const graph = run.stages?.length ? run.stages : null;
    if (run.workflow === "diff-review" || run.workflow === implementationWorkflow) {
      const version = run.workflow_version;
      const caption = version === undefined ? "Legacy review · workflow stages were not recorded." :
        graph ? `Workflow v${version} stages` : `Workflow v${version} · stage details unavailable.`;
      const note = element("p", caption);
      note.dataset.factoryStageDetail = "";
      card.append(note);
    }
    const steps = element("ol");
    if (graph) {
      steps.className = "studio-factory-stages";
      steps.setAttribute("aria-label", "Workflow stages");
    }
    for (const entry of graph ?? run.steps) {
      const step = graph ? run.steps.find(row => row.id === entry.id) : entry;
      const item = element("li");
      if (graph) item.dataset.factoryStage = entry.id;
      if (!step) item.dataset.factoryStageDetail = "";
      item.append(element("strong", entry.label || entry.id));
      const state = graph ? stageStates[entry.state] : entry.state;
      const activity = entry.state === "blocked" ? "" : step?.activity;
      item.append(element("p", [step?.model, state, stageOutcomes[entry.outcome], activity].filter(Boolean).join(" · ")));
      if (entry.depends_on?.length) {
        const labels = entry.depends_on.map(id => graph.find(row => row.id === id)?.label || id);
        const dependency = element("p", `Depends on: ${labels.join(", ")}`);
        dependency.dataset.factoryStageDetail = "";
        item.append(dependency);
      }
      if (step?.session_id) item.append(element("code", step.session_id));
      if (step && canReadFinding(run, step)) {
        const button = element("button", `View ${step.label || step.id} findings`);
        button.type = "button";
        button.addEventListener("click", event => {
          if (event.isTrusted) void showFinding(run, step);
        });
        item.append(button);
      }
      steps.append(item);
    }
    if (steps.childElementCount) card.append(steps);
  }

  function syncRunSelection() {
    const id = selectedID();
    for (const button of runs.querySelectorAll("[data-factory-run]")) {
      const active = button.dataset.factoryRun === id;
      button.setAttribute("aria-pressed", String(active));
      const card = button.closest("article");
      card.classList.toggle("studio-factory-selected", active);
      for (const detail of card.querySelectorAll("[data-factory-stage-detail]")) detail.hidden = !active;
      if (active && focusSelection && watching()) {
        focusSelection = false;
        button.focus();
      }
    }
  }

  function selectRun(id) {
    if (selectedID() !== id) clearFindings();
    selected = { run_id: id, workspace_id: snapshot.workspace_id, generation: snapshot.generation };
    focusSelection = false;
    syncRunSelection();
  }

  function currentFinding(target) {
    if (!visible() || finding !== target || !sameScope(target) || selectedID() !== target.run_id) return false;
    const run = snapshot.runs.find(row => row.id === target.run_id);
    return run?.steps.some(step => canReadFinding(run, step) && step.id === target.role &&
      step.session_id === target.session_id && step.model === target.model) === true;
  }

  async function showFinding(run, step) {
    if (!visible() || !canReadFinding(run, step)) return;
    selectRun(run.id);
    clearFindings();
    const target = finding = { ...selected, role: step.id, session_id: step.session_id, model: step.model };
    findings.hidden = false;
    findingsTitle.textContent = `${step.label || step.id} findings · ${run.id}`;
    findingsStatus.textContent = "Loading verified findings…";
    findingsTitle.focus();
    const { run_id, role, generation } = target;
    try {
      // A slower read for an earlier choice keeps this one loading instead of failing it.
      const result = await runLive(22, JSON.stringify({ run_id, role, generation }),
        { wanted: () => currentFinding(target) });
      if (!currentFinding(target)) return;
      const value = result?.finding;
      if (result?.workspace_id !== target.workspace_id || result.generation !== generation ||
          value?.run_id !== run_id || value.role !== role || value.session_id !== target.session_id ||
          value.model !== target.model || typeof value.text !== "string" || !value.text.trim() ||
          typeof value.truncated !== "boolean" || typeof result.can_open !== "boolean") throw new TypeError();
      findingsText.textContent = value.text;
      findingsText.hidden = false;
      findingsStatus.textContent = value.truncated ? "Findings clipped." : "";
      findingsOpen.hidden = !result.can_open;
    } catch {
      if (currentFinding(target)) findingsStatus.textContent = "Verified findings are unavailable.";
    }
  }

  async function openFindingSession() {
    const target = finding;
    if (!target || findingsOpen.hidden || findingsOpen.disabled || !currentFinding(target)) return;
    const { run_id, role, session_id, generation } = target;
    findingsOpen.disabled = true;
    findingsOpenStatus.textContent = "";
    try {
      const result = await runLive(21, JSON.stringify({
        action: "open_finding_session", payload: { run_id, role, session_id }, generation,
      }));
      if (!currentFinding(target)) return;
      if (result?.status === "unavailable") {
        findingsText.textContent = "";
        findingsText.hidden = findingsOpen.hidden = true;
        findingsStatus.textContent = "The Factory session is no longer available.";
        return;
      }
      findingsOpenStatus.textContent = result?.status === "accepted" ? "Open requested in the OpenCode terminal." :
        "Open request could not be confirmed by the OpenCode terminal.";
    } catch {
      if (currentFinding(target)) findingsOpenStatus.textContent = "Open request could not be confirmed by the OpenCode terminal.";
    } finally {
      if (finding === target) findingsOpen.disabled = false;
    }
  }

  function updateControls() {
    syncTab();
    start.hidden = !has(startAction());
    implementationForm.hidden = !has("start_implementation");
    const unconfirmed = !writing && unconfirmedImplementation &&
      (!snapshot || snapshot.workspace_id === unconfirmedImplementation);
    // Another start could queue a duplicate, so the user checks the run list first.
    implementationForm.querySelector("button").disabled = !!unconfirmed || !mayWrite("start_implementation") ||
      (has("model_catalog") && !catalog.modelsFor(implementationForm));
    implementationStatus.textContent = unconfirmed
      ? "Python implementation start could not be confirmed. Check the run list before starting again." : "";
    implementationAck.hidden = !(unconfirmed && snapshot);
    configure.hidden = !has("configure_review") || has("model_catalog");
    pause.hidden = !has(queueAction());
    pause.disabled = !mayWrite(queueAction());
    pause.textContent = snapshot?.paused ? "Resume queue" : "Pause queue";
    start.querySelector("button").disabled = !!pendingStart || !mayWrite(startAction()) || !reviewChoice();
    const currentStart = visible() && pendingStart?.workspace_id === snapshot.workspace_id ? pendingStart : null;
    startReceipt.hidden = !currentStart;
    verifyStart.disabled = !currentStart || !mayWrite("start_workflow");
    startInputs.textContent = currentStart
      ? `Original review: ${currentStart.base} → ${currentStart.head} · Implementation reviewer: ${currentStart.coder} · Independent reviewer: ${currentStart.reviewer}`
      : "";
    configure.querySelector("button").disabled = !mayWrite("configure_review");
    for (const button of runs.querySelectorAll("[data-factory-action]")) {
      button.hidden = !has(button.dataset.factoryAction);
      button.disabled = !mayWrite(button.dataset.factoryAction);
    }
  }

  function syncTab() {
    factoryTab.disabled = panel.hidden && !canOpen();
  }

  function showSessions() {
    if (panel.hidden) return;
    panel.hidden = true;
    factoryTab.setAttribute("aria-pressed", "false");
    chatTab.setAttribute("aria-pressed", "true");
    showChat(true);
    orchestrator.hide();
    suspend();
  }

  function clearSnapshot() {
    const restoreFocus = alive() && !document.hidden && !panel.hidden && classic.contains(document.activeElement);
    snapshot = null;
    clearFindings();
    needsRefresh = true;
    runsKey = null;
    reviewModels = {};
    const offline = "Factory is offline for this workspace. Start it separately to see runs and use queue controls.";
    if (queue.textContent !== offline) queue.textContent = offline;
    for (const input of modelInputs) input.placeholder = "";
    catalog.sync(null);
    workflows.replaceChildren();
    runsTitle.hidden = true;
    runs.replaceChildren();
    feedback.textContent = "";
    updateControls();
    if (restoreFocus) factoryTab.focus({ preventScroll: true });
  }

  function resetForms() {
    for (const form of [configure, start, implementationForm]) form.reset();
  }

  function accept(value) {
    if (value?.ready !== true || !/^[0-9a-f]{32}$/u.test(value.workspace_id) ||
        typeof value.generation !== "string" || value.generation.length !== 32 || !/^[0-9a-f]{32}$/u.test(value.generation) ||
        !Array.isArray(value.capabilities) || !Array.isArray(value.workflows) || !Array.isArray(value.runs)) {
      clearSnapshot();
      return;
    }
    if (snapshot && (snapshot.workspace_id !== value.workspace_id || snapshot.generation !== value.generation)) {
      clearSnapshot();
    }
    snapshot = value;
    if (formsWorkspace && formsWorkspace !== value.workspace_id) resetForms();
    formsWorkspace = value.workspace_id;
    if (outcome?.workspace_id === value.workspace_id) feedback.textContent = outcome.text;
    outcome = null;
    catalog.sync(snapshot);
    if (!sameScope(selected)) {
      selected = null;
      focusSelection = false;
    }
    if (finding && !currentFinding(finding)) clearFindings();
    needsRefresh = false;
    const status = value.paused ? "Queue paused" : "Queue open";
    if (queue.textContent !== status) queue.textContent = status;
    runsTitle.hidden = false;
    const review = value.workflows.find(workflow => workflow.id === "diff-review");
    reviewModels = review?.models ?? {};
    for (const input of modelInputs) input.placeholder = reviewModels[input.name] || "provider/model";
    workflows.replaceChildren(...value.workflows.map(workflow => {
      const label = `${workflow.label || workflow.id}${workflow.version ? ` v${workflow.version}` : ""}`;
      const models = workflow.id === implementationWorkflow || (workflow.id === "diff-review" && has("model_catalog")) ? " · Choose models for each run" :
        ` · Coder: ${workflow.models.coder || "Not set"} · Reviewer: ${workflow.models.reviewer || "Not set"}`;
      return element("li", label + models);
    }));
    const key = JSON.stringify([has("finding_target"), value.runs]);
    if (key !== runsKey) {
      runsKey = key;
      runs.replaceChildren();
      if (!value.runs.length) runs.append(element("p", "No Factory runs yet."));
      for (const run of value.runs) {
        const card = element("article");
        card.append(element("h4", run.label || run.workflow || run.id));
        const proposal = run.workflow === "patch-proposal";
        const implementation = run.workflow === implementationWorkflow;
        const refs = (proposal || implementation) && run.base ? `Base: ${run.base}` :
          run.base && run.head ? `${run.base} → ${run.head}` : run.head || run.base;
        card.append(element("p", [run.id, run.state, run.source, refs].filter(Boolean).join(" · ")));
        if ((run.workflow === "diff-review" || implementation) && runID(run.id)) {
          const button = element("button", "Select run");
          button.type = "button";
          button.dataset.factoryRun = run.id;
          button.setAttribute("aria-label", `Select run ${run.id}`);
          button.addEventListener("click", event => {
            if (event.isTrusted && visible()) selectRun(run.id);
          });
          card.append(button);
        }
        if (run.cancel_requested) card.append(element("p", "Cancellation pending in the worker."));
        if (proposal || implementation) appendProposalDetails(card, run);
        else if (Object.hasOwn(reasons, run.reason)) card.append(element("p", reasons[run.reason]));
        if (implementation && Object.hasOwn(implementationReasons, run.reason)) {
          card.append(element("p", implementationReasons[run.reason]));
        }
        appendRunSteps(card, run);
        for (const [action, label, allowed] of runActions) {
          if (!allowed(run)) continue;
          const button = element("button", label);
          button.type = "button";
          button.dataset.factoryAction = action;
          button.setAttribute("aria-label", `${label} ${run.id}`);
          button.addEventListener("click", event => {
            if (event.isTrusted && snapshot?.runs.some(row => row.id === run.id && allowed(row))) {
              void mutate(action, { run_id: run.id });
            }
          });
          card.append(button);
        }
        runs.append(card);
      }
    }
    syncRunSelection();
    updateControls();
  }

  function schedule(delay) {
    clearTimeout(timer);
    if (watching() && !reading && !writing) timer = setTimeout(refresh, delay);
  }

  async function refresh() {
    if (!watching() || reading || writing) return;
    const ticket = epoch;
    reading = true;
    try {
      const value = await runLive(20);
      if (watching() && epoch === ticket) accept(value?.factory);
    } catch {
      if (epoch === ticket) clearSnapshot();
    } finally {
      reading = false;
      schedule(epoch === ticket ? (snapshot ? 3000 : 6000) : 0);
    }
  }

  async function mutate(action, payload) {
    const verify = action === "verify_workflow_start";
    const durable = verify || action === "start_workflow";
    const implementation = action === "start_implementation";
    if (!mayWrite(verify ? "start_workflow" : action)) return;
    const { generation, workspace_id } = snapshot;
    if (durable && (pendingStart !== payload || payload.workspace_id !== workspace_id)) return;
    const ticket = ++epoch;
    writing = needsRefresh = true;
    outcome = null;
    if (implementation) unconfirmedImplementation = workspace_id;
    updateControls();
    feedback.textContent = "Submitting Factory action…";
    try {
      const text = JSON.stringify({ action, payload, generation });
      if (implementation) delete payload.goal;
      const result = await runLive(21, text);
      if (durable && pendingStart !== payload) return;
      const starting = durable || implementation || action === "start_review";
      const admitted = starting && result?.status === "applied" && runID(result.run_id) &&
        (!(durable || implementation) || (result.workspace_id === workspace_id && result.generation === generation)) &&
        (!durable || result.request_key === payload.request_key);
      if (durable && (admitted || Object.hasOwn(refusedStarts, result?.status) || (!verify && result === null))) {
        pendingStart = null;
      }
      if (implementation && (admitted || Object.hasOwn(refusedStarts, result?.status) || result === null)) {
        unconfirmedImplementation = null;
      }
      if (admitted) {
        if (selectedID() !== result.run_id) clearFindings();
        selected = { run_id: result.run_id, workspace_id, generation };
        focusSelection = watching() && epoch === ticket;
        syncRunSelection();
        catalog.resetForm(implementation ? implementationForm : start);
      }
      const message = admitted ? `${accepted[action]} Run ${result.run_id}.` :
        Object.hasOwn(refusedStarts, result?.status) ? refusedStarts[result.status] :
        result === null ? "Studio is busy. No Factory action was sent." : "";
      if (!online() || epoch !== ticket) {
        // The view moved on, but a definitive answer about a start still counts.
        if (starting && message) outcome = { workspace_id, text: message };
        return;
      }
      if (result?.status === "unavailable") clearSnapshot();
      else if (result?.status === "applied" && !starting) {
        feedback.textContent = accepted[action];
        if (action === "configure_review") configure.reset();
      } else if (message) feedback.textContent = message;
      else if (implementation) feedback.textContent = "";
      else if (durable) feedback.textContent = "Review start could not be confirmed. Verify the original review start.";
      else feedback.textContent = "Factory action could not be confirmed. Check the latest runs before trying again.";
    } catch {
      if (online() && epoch === ticket) {
        feedback.textContent = implementation ? "" : durable ? "Review start could not be confirmed. Verify the original review start." :
          "Factory action could not be confirmed. Check the latest runs before trying again.";
      }
    } finally {
      writing = false;
      if (implementation) updateControls();
      schedule(0);
    }
  }

  function suspend() {
    epoch += 1;
    clearTimeout(timer);
    clearSnapshot();
  }

  chatTab.addEventListener("click", event => {
    if (event.isTrusted && alive()) showSessions();
  }, listenerOptions);
  factoryTab.addEventListener("click", event => {
    if (!event.isTrusted || !alive() || !canOpen() || !panel.hidden) return;
    openLayout();
    showChat(false);
    panel.hidden = false;
    chatTab.setAttribute("aria-pressed", "false");
    factoryTab.setAttribute("aria-pressed", "true");
    updateControls();
    schedule(0);
    orchestrator.show();
  }, listenerOptions);
  pause.addEventListener("click", event => {
    if (event.isTrusted) void mutate(queueAction(), {});
  }, listenerOptions);
  start.addEventListener("submit", event => {
    event.preventDefault();
    const action = startAction();
    const models = reviewChoice();
    if (!event.isTrusted || pendingStart || !mayWrite(action) || !models) return;
    let payload = {
      base: start.elements.base.value.trim(), head: start.elements.head.value.trim(),
      coder: models.coder, reviewer: models.reviewer,
    };
    if (action === "start_workflow") {
      // Same wire shape as the native client's generation-qualified request key.
      const nonce = Array.from(win.crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, "0")).join("");
      payload = pendingStart = Object.freeze({ ...payload, workspace_id: snapshot.workspace_id,
        request_key: `${snapshot.generation}.${nonce}` });
    }
    void mutate(action, payload);
  }, listenerOptions);
  verifyStart.addEventListener("click", event => {
    if (event.isTrusted && pendingStart && !verifyStart.disabled) void mutate("verify_workflow_start", pendingStart);
  }, listenerOptions);
  implementationAck.addEventListener("click", event => {
    if (!event.isTrusted) return;
    unconfirmedImplementation = null;
    updateControls();
  }, listenerOptions);
  implementationForm.addEventListener("submit", event => {
    event.preventDefault();
    if (!event.isTrusted || !mayWrite("start_implementation")) return;
    const fields = implementationForm.elements;
    const payload = { workspace_id: snapshot.workspace_id, goal: fields.goal.value };
    if (new TextEncoder().encode(payload.goal).byteLength > 1024 || !payload.goal.trim()) {
      feedback.textContent = "Enter a goal of at most 1,024 UTF-8 bytes.";
      return;
    }
    const models = has("model_catalog") ? catalog.modelsFor(implementationForm) :
      Object.fromEntries(["implementer", "reviewer", "independent_reviewer"].map(name => [name, fields[name].value.trim()]));
    if (!models) return;
    for (const name of ["base", "path", "image"]) {
      payload[name] = fields[name].value.trim();
    }
    void mutate("start_implementation", { ...payload, ...models });
  }, listenerOptions);
  configure.addEventListener("submit", event => {
    event.preventDefault();
    if (event.isTrusted && !configure.hidden) {
      const models = Object.fromEntries(modelInputs.map(input => [input.name, input.value.trim() || reviewModels[input.name] || ""]));
      void mutate("configure_review", models);
    }
  }, listenerOptions);
  findingsOpen.addEventListener("click", event => {
    if (event.isTrusted) void openFindingSession();
  }, listenerOptions);
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) suspend();
    else schedule(0);
  }, listenerOptions);
  win.addEventListener("offline", suspend, listenerOptions);
  win.addEventListener("online", () => schedule(0), listenerOptions);
  for (const event of ["popstate", "hashchange"]) {
    win.addEventListener(event, () => { suspend(); schedule(0); }, listenerOptions);
  }
  listenerOptions.signal.addEventListener("abort", () => { suspend(); resetForms(); }, { once: true });
  clearSnapshot();
  nav.hidden = false;
  return { showSessions, visible, syncTab, orchestrator };
}

function offerChat(modules, key, sessionID, nativeOrigin, currentPage, readOnly = false, sendOnly = false, liveRail = false, livePanelsMod = null, slashMod = null) {
  const mount = document.getElementById("studio-chat");
  const refresh = document.getElementById("studio-refresh-chat");
  const notice = document.getElementById("studio-chat-status");
  const chat = liveRail ? null : document.getElementById("studio-open-chat");
  const stock = liveRail ? null : document.getElementById("studio-open-stock");
  const viewStatus = liveRail ? null : document.getElementById("studio-view-status");
  const checkTurn = sendOnly ? document.getElementById("studio-check-turn") : null;
  const turnStatus = sendOnly ? document.getElementById("studio-original-turn-status") : null;
  const transcriptMount = document.getElementById("workspace-studio-transcript");
  const draft = readOnly ? document.getElementById("studio-chat-draft") : null;
  if (readOnly && (draft?.localName !== "textarea" || !mount.contains(draft) || draft.closest("form"))) {
    throw new TypeError();
  }
  const controller = new AbortController();
  const alive = () => !controller.signal.aborted && currentPage() && mount.isConnected &&
    frameHost.isConnected && chatChoice.isConnected;
  const active = () => alive() && !mount.hidden;
  // Hiding the view is not loss of document/selection. The composer must not
  // discard its draft when the same exact root is shown again.
  let root = Object.freeze({ sessionID, generation: 0 });
  let boundSession = liveRail ? null : sessionID;
  let switching = false;
  const canSend = () => !liveRail || (!switching && (
    root.sessionID === NEW_DRAFT_ID || root.sessionID === boundSession
  ));
  const selection = () => alive() ? root : null;
  const endpoint = `${location.origin}/oc-box/studio/chat`;
  const originalFrameURL = `${nativeOrigin}/oc-box/studio/original-frame`;
  const encoder = new TextEncoder();
  const checking = "Checking the original transcript once. Queueing does not confirm execution.";
  const manual = liveRail
    ? "Message queued; transcript updates automatically."
    : "Queueing does not confirm execution or a reply. Use Refresh transcript to check again.";
  let ordinal = 0, pending = null, opening = false, attempted = false;
  let priorityOps = 0, switchSeq = 0;
  let pendingWaiters = [];
  const reads = new Map();
  let readGeneration = 0;
  let lastTranscriptKey = "";
  let chatActive = false;
  let chatPollTimer = null;
  let queuePollTimer = null;
  let queuePolling = false;
  let queueRevision = 0;
  let queuePollDelay = 1500;
  let queue = null;
  let forceScrollEnd = false;
  let scrollEndRaf = null;
  let factory = null;

  const independentRead = (kind, sample = null) => liveRail && sample === null && liveReadKinds.has(kind);
  const readReady = kind => {
    if (!alive()) return false;
    if (sessionReadKinds.has(kind) && (switching || opening || changesSelection(pending?.kind))) return false;
    if (kind === 1) return active();
    if (kind === 22 || kind === 23) return factory?.visible() === true;
    if (kind === 24) return factory?.orchestrator.mayRead() === true;
    if (kind === 19) return liveRail && active() && !mount.inert && root.sessionID !== NEW_DRAFT_ID &&
      boundSession === root.sessionID;
    return true;
  };

  function invalidateSessionReads() {
    readGeneration += 1;
    queue?.reset(null);
    for (const kind of sessionReadKinds) {
      const read = reads.get(kind);
      if (!read) continue;
      reads.delete(kind);
      read.abort.abort();
      read.finish();
    }
    transcript.cancelEarlier?.();
  }

  async function waitForRead(kind) {
    const read = reads.get(kind);
    if (!read) return;
    let timer;
    try {
      await Promise.race([read.done, new Promise(resolve => { timer = setTimeout(resolve, 3000); })]);
    } finally {
      clearTimeout(timer);
    }
  }

  function scrollTranscriptToEnd() {
    if (!liveRail) return;
    const sid = root.sessionID;
    const apply = () => {
      if (!alive() || root.sessionID !== sid) return;
      transcriptMount.scrollTop = transcriptMount.scrollHeight;
    };
    apply();
    if (typeof requestAnimationFrame === "function") {
      if (scrollEndRaf !== null) cancelAnimationFrame(scrollEndRaf);
      scrollEndRaf = requestAnimationFrame(() => {
        scrollEndRaf = null;
        apply();
      });
    }
  }

  function waitForIdle(timeoutMs = 10000) {
    if (!pending) return Promise.resolve();
    return new Promise(resolve => {
      const done = () => {
        clearTimeout(t);
        pendingWaiters = pendingWaiters.filter(fn => fn !== done);
        resolve();
      };
      const t = setTimeout(done, timeoutMs);
      pendingWaiters.push(done);
    });
  }

  let priorityChain = Promise.resolve();
  function withPriority(fn) {
    priorityOps += 1;
    const run = async () => {
      try {
        const dl = performance.now() + 10000;
        while ((pending || opening) && alive() && performance.now() < dl) {
          await waitForIdle(Math.max(50, dl - performance.now()));
        }
        return await fn();
      } finally {
        priorityOps -= 1;
      }
    };
    const next = priorityChain.then(run, run);
    priorityChain = next.then(() => {}, () => {});
    return next;
  }
  let stockFrame = null, stockMounted = false, stockWindow = null;
  let originalCheck = null;
  let follow = null, viewEpoch = {};

  const originalVisible = () => alive() && !document.hidden && !chatChoice.hidden &&
    document.getElementById("studio-frame") === frameHost &&
    document.getElementById("studio-chat-choice") === chatChoice &&
    document.getElementById("studio-chat") === mount && chatChoice.dataset.session === root.sessionID &&
    checkTurn?.parentNode === chatChoice && turnStatus?.parentNode === chatChoice &&
    mount.hidden && mount.inert && !frameHost.hidden && !frameHost.inert &&
    !opening && stockMounted && stockWindow !== null && frameHost.children.length === 1 &&
    stockFrame.parentNode === frameHost && stockFrame.contentWindow === stockWindow &&
    stockFrame.src === originalFrameURL && !stockFrame.hidden && !stockFrame.inert;
  const ownsOriginalCheck = check => originalCheck === check && originalVisible();
  const currentOriginalCheck = check => ownsOriginalCheck(check) &&
    !check.abort.signal.aborted && performance.now() < check.deadline;
  const checkingOriginal = () => originalCheck !== null && pending === originalCheck;

  const followVisible = () => active() && !document.hidden && !mount.inert &&
    document.getElementById("studio-chat") === mount &&
    document.getElementById("workspace-studio-transcript") === transcriptMount && mount.contains(transcriptMount);
  const ownsFollow = sample => follow === sample && viewEpoch === sample.epoch &&
    followVisible() && selection() === sample.root;
  const currentFollow = sample => ownsFollow(sample) && !sample.abort.signal.aborted &&
    performance.now() < sample.deadline;
  const followingRead = () => follow !== null && pending === follow;

  function stopFollow() {
    viewEpoch = {}; // Also disqualify an outstanding Send receipt from starting a read.
    if (follow === null) return;
    const sample = follow;
    follow = null;
    clearTimeout(sample.start);
    clearTimeout(sample.timeout);
    sample.abort.abort();
    if (notice.textContent === checking) notice.textContent = manual;
  }

  function stopOriginalCheck() {
    originalCheck?.abort.abort();
    originalCheck = null;
    if (turnStatus) turnStatus.textContent = "";
  }

  function stopObservations() {
    stopFollow();
    stopOriginalCheck();
  }

  function followOnce(epoch) {
    if (viewEpoch !== epoch || !followVisible()) return;
    // The queue receipt is independent of the read result. Take one ordinary
    // snapshot, then defer to Refresh.
    const lifetime = 6000;
    const sample = follow = { epoch, root, abort: new AbortController(), deadline: performance.now() + lifetime };
    notice.textContent = checking;
    sample.timeout = setTimeout(() => { if (follow === sample) stopFollow(); }, lifetime);
    sample.start = setTimeout(async () => {
      try {
        if (currentFollow(sample)) await load(false, sample);
      } catch {
        // The helper is an optional observation, never part of Send.
      } finally {
        if (follow === sample) stopFollow();
      }
    }, 750);
  }

  function controls() {
    refresh.disabled = pending !== null || opening || reads.has(1);
    if (liveRail) {
      factory?.syncTab();
      transcript.updateEarlier?.();
      return;
    }
    chat.disabled = (pending !== null && !checkingOriginal()) || opening || !mount.hidden;
    stock.disabled = (pending !== null && !(stockMounted && followingRead())) ||
      opening || (!stockMounted && attempted) || !frameHost.hidden;
    if (checkTurn && turnStatus) {
      checkTurn.hidden = turnStatus.hidden = !originalVisible();
      checkTurn.disabled = checkTurn.hidden || pending !== null;
    }
  }

  async function action(kind, text = "", sample = null, onProgress = null) {
    const fromOriginal = sample !== null && sample === originalCheck;
    const reading = independentRead(kind, sample);
    const generation = readGeneration;
    const read = reading ? { abort: new AbortController(), finish: null, done: null } : null;
    const current = () => {
      if (read !== null) {
        return readReady(kind) && !read.abort.signal.aborted &&
          (!sessionReadKinds.has(kind) || generation === readGeneration);
      }
      if (sample === null) return kind >= 5 ? alive() : active();
      return fromOriginal ? currentOriginalCheck(sample) : currentFollow(sample);
    };
    if (!current() || (kind === 19 && !reading) ||
        (reading ? reads.has(kind) : pending !== null) || ordinal >= 0xffffffff ||
        (sample !== null && (kind !== 1 || text !== ""))) throw new TypeError();
    if (readOnly && ((kind !== 1 && kind !== 3) || text !== "")) throw new TypeError();
    if (liveRail && !canSend() && [2, 11, 13, 16, 18].includes(kind)) {
      return { status: "refused", message: "Select a session and wait for confirmation before sending." };
    }
    const abortRead = () => read?.abort.abort();
    if (read !== null) {
      read.done = new Promise(resolve => { read.finish = resolve; });
      reads.set(kind, read);
      controller.signal.addEventListener("abort", abortRead, { once: true });
    } else {
      if (liveRail && changesSelection(kind)) invalidateSessionReads();
      pending = sample ?? { kind };
    }
    const signal = (read?.abort ?? sample?.abort ?? controller).signal;
    if (!reading || kind === 1) controls();
    try {
      const value = encoder.encode(text);
      const allowLarge = kind === 11 || kind === 13 || kind === 14;
      if (value.length > (allowLarge ? 36 * 1024 * 1024 : kind === 25 ? 16384 : 4096)) throw new TypeError();
      const prefix = new Uint8Array(5);
      new DataView(prefix.buffer).setUint32(0, ++ordinal);
      prefix[4] = kind;
      const tag = await sign(key, "oc-box/studio-manager/chat-action/v1\0", prefix, value);
      if (!current() || (kind === 21 && !factory?.visible()) ||
          (kind === 25 && !factory?.orchestrator.mayWrite())) throw new TypeError();
      const body = concatBytes(prefix, tag, value);
      let buffer;
      if (allowLarge && onProgress && livePanelsMod?.postBinaryWithProgress) {
        buffer = await livePanelsMod.postBinaryWithProgress(
          endpoint, body, signal, onProgress, 512 * 1024,
        );
        if (!current()) throw new TypeError();
      } else {
        const response = await fetch(endpoint, {
          method: "POST", credentials: "omit", mode: "same-origin", redirect: "error", cache: "no-store",
          headers: { "Content-Type": "application/octet-stream" }, signal, body,
        });
        if (!current() || response.type !== "basic" || response.status !== 200 || response.redirected ||
            response.url !== endpoint || response.headers.get("cache-control") !== "no-store" ||
            response.headers.get("content-type") !== "application/json" || response.headers.has("content-encoding") ||
            !response.body) throw new TypeError();
        const sizeText = response.headers.get("content-length");
        const size = Number(sizeText);
        const maxReply = kind === 15 ? 6 * 1024 * 1024 : (kind === 1 || kind >= 4) ? 512 * 1024 : 64;
        if (String(size) !== sizeText || !Number.isSafeInteger(size) || size <= 0 ||
            size > maxReply) throw new TypeError();
        buffer = new Uint8Array(size);
        const reader = response.body.getReader();
        let n = 0, ended = false;
        try {
          for (;;) {
            const chunk = await reader.read();
            if (!current()) throw new TypeError();
            if (chunk.done) { ended = true; break; }
            if (!chunk.value.byteLength || chunk.value.byteLength > size - n) throw new TypeError();
            buffer.set(chunk.value, n);
            n += chunk.value.byteLength;
          }
        } finally {
          if (!ended) void reader.cancel().catch(() => {});
          reader.releaseLock();
        }
        if (n !== size || !current()) throw new TypeError();
      }
      const raw = new TextDecoder("utf-8", { fatal: true, ignoreBOM: kind === 2 || sample !== null }).decode(buffer);
      const result = JSON.parse(raw);
      // Only accept the original route's compact receipt for starting a read.
      if ((kind === 2 || sample !== null) && JSON.stringify(result) !== raw) throw new TypeError();
      // The server can have changed sessions after a lost switch receipt. Keep
      // metadata for that selection out of the browser's confirmed root.
      if (reading && kind === 10 && root.sessionID !== NEW_DRAFT_ID && result?.session_id !== root.sessionID) return null;
      if (liveRail && kind === 13 && result?.ok &&
          (text === '{"action":"undo"}' || text === '{"action":"redo"}')) {
        transcript.invalidateEarlier?.();
        lastTranscriptKey = "";
      }
      return result;
    } finally {
      if (read !== null) {
        controller.signal.removeEventListener("abort", abortRead);
        if (reads.get(kind) === read) reads.delete(kind);
        read.finish();
      } else {
        pending = null;
        const waiters = pendingWaiters;
        pendingWaiters = [];
        for (const wake of waiters) wake();
      }
      if (!reading || kind === 1) controls();
      else if (kind === 19) transcript.updateEarlier?.();
    }
  }

  const NEW_DRAFT_ID = livePanelsMod?.NEW_CHAT_DRAFT_ID || "__new__";
  let draftModel = null;
  let draftAgent = "";
  let lastAssistantDigest = "";
  let markSessionOpened = () => {};
  let renameSessionLocal = () => {};
  let setSessionBlink = () => {};
  let reportTuiSync = () => {};
  let applyStudioLayout = () => {};
  let focusRailSearch = () => {};
  let slashApi = null;
  let questions = null;
  const navActionsByKind = new Map();

  function openInspectorTab(kind) {
    setTimeout(() => {
      if (!alive()) return;
      applyStudioLayout("studio", "inspector");
      const entry = navActionsByKind.get(kind);
      if (entry?.activate) {
        entry.activate();
        const titleEl = document.getElementById("studio-inspector-title");
        if (titleEl && entry.label) titleEl.textContent = entry.label;
      } else {
        handleLivePanel?.(kind);
      }
    }, 0);
  }

  function markChatActive() {
    if (!liveRail || !active()) return;
    notice.textContent = manual;
    chatActive = true;
    forceScrollEnd = true;
    transcript.setActivity?.({
      running: true, phase: "thinking", label: "Queued · waiting for OpenCode…", tools: [], jobs: 0,
    });
    scrollTranscriptToEnd();
    scheduleChatPoll(450);
  }

  function assistantDigest(value) {
    if (!value || !Array.isArray(value.messages)) return "";
    return value.messages
      .filter(m => m && m.role === "assistant")
      .map(m => `${m.id}:${typeof m.text === "string" ? m.text.length : 0}`)
      .join("|");
  }

  async function createNewSession() {
    if (!liveRail || !alive()) return;
    factory?.showSessions();
    slashApi?.hideAll();
    const ok = await withPriority(async () => {
      if (!alive() || pending || opening) return false;
      const created = await action(14, JSON.stringify({ action: "create" }));
      if (!alive() || !created?.ok || typeof created.switchSession !== "string") return false;
      reportTuiSync(created.tuiSynced);
      if (!promoteDraftSession(created.switchSession, created.session || null)) return false;
      await load(true);
      return true;
    });
    if (!alive()) return;
    if (ok) {
      composer?.focus?.();
      if (refreshRail) void refreshRail({ wait: true });
      if (refreshSidebar) void refreshSidebar();
      if (liveRail) scheduleChatPoll(2500);
      return;
    }
    // Fallback to local draft if session creation was unavailable.
    openNewChatDraft();
  }

  function openNewChatDraft() {
    if (!liveRail || !alive()) return;
    factory?.showSessions();
    switchSeq += 1;
    switching = false;
    invalidateSessionReads();
    stopObservations();
    stopChatPoll();
    slashApi?.hideAll();
    root = Object.freeze({ sessionID: NEW_DRAFT_ID, generation: root.generation + 1 });
    questions?.clear();
    lastTranscriptKey = "";
    lastAssistantDigest = "";
    chatActive = false;
    transcript.showDraft?.({ model: draftModel, agent: draftAgent });
    notice.textContent = "";
    composer?.refresh();
    composer?.focus?.();
    syncRailActive(NEW_DRAFT_ID, "New chat");
  }

  function promoteDraftSession(newSid, sessionItem = null, { noticeMessage = "" } = {}) {
    if (!/^ses[A-Za-z0-9_-]{1,125}$/u.test(newSid)) return false;
    switchSeq += 1;
    switching = false;
    boundSession = newSid;
    root = Object.freeze({ sessionID: newSid, generation: root.generation + 1 });
    chatChoice.dataset.session = newSid;
    draftModel = null;
    draftAgent = "";
    lastTranscriptKey = "";
    lastAssistantDigest = "";
    markSessionOpened(newSid, sessionItem);
    syncRailActive(newSid, sessionItem?.title || "New chat");
    composer?.refresh();
    scheduleQueuePoll(0);
    if (noticeMessage) composer?.setNotice?.(noticeMessage);
    return true;
  }

  async function readEarlier(token, ticket) {
    const scope = root;
    const generation = readGeneration;
    const current = () => readReady(19) && root === scope && generation === readGeneration &&
      scope.sessionID === ticket.sessionID && scope.generation === ticket.generation;
    if (!current()) return null;
    const value = await action(19, token);
    if (!current()) return null;
    if (typeof value?.sessionID === "string" && value.sessionID !== scope.sessionID) {
      unconfirmSelection();
      return null;
    }
    return value;
  }

  const transcript = (liveRail && livePanelsMod?.createLiveTranscriptView)
    ? livePanelsMod.createLiveTranscriptView(transcriptMount, selection, {
      readEarlier, canReadEarlier: () => readReady(19) && !reads.has(19),
    })
    : modules[0].createStudioTranscriptView(transcriptMount, selection);
  const composerMount = document.getElementById("workspace-studio-composer");
  const composerSend = async ({ sessionID, generation, text, files = [], onProgress = null }) => {
    const run = async () => {
      if (!active() || !canSend() || pending || opening || sessionID !== root.sessionID ||
          generation !== root.generation) return "refused";
      stopFollow();
      const epoch = viewEpoch;
      if (liveRail && slashApi && typeof text === "string") {
        const trimmed = text.trim();
        if (trimmed.startsWith("/") || (trimmed.startsWith("!") && !trimmed.includes("\n") && trimmed.length > 1)) {
          const slashRes = await slashApi.executeSlash(text, files, onProgress);
          if (slashRes !== null) return slashRes;
        }
      }
      if (liveRail && root.sessionID === NEW_DRAFT_ID) {
        const payload = {
          action: "create_and_send",
          text,
          ...(Array.isArray(files) && files.length > 0 ? { files } : {}),
          ...(draftModel ? { model: draftModel } : {}),
          ...(draftAgent ? { agent: draftAgent } : {}),
        };
        const result = await action(14, JSON.stringify(payload), null, onProgress);
        const code = result?.status;
        if (!result || typeof code !== "string" || !["queued", "refused", "unconfirmed"].includes(code)) {
          throw new TypeError();
        }
        if (typeof result.switchSession === "string") {
          const errNotice = code === "queued"
            ? ""
            : (result.message || (code === "refused"
              ? "Session created, but message was refused."
              : "Session created, but send delivery could not be confirmed."));
          if (promoteDraftSession(result.switchSession, result.session || null, { noticeMessage: errNotice })) {
            if (code === "queued" && active()) {
              notice.textContent = manual;
              chatActive = true;
              forceScrollEnd = true;
              transcript.setActivity?.({
                running: true, phase: "thinking", label: "Queued · waiting for OpenCode…", tools: [], jobs: 0,
              });
              scheduleChatPoll(350);
            }
            setTimeout(() => {
              if (!alive()) return;
              if (refreshRail) void refreshRail({ wait: true });
              if (refreshSidebar) void refreshSidebar();
            }, 0);
          }
        }
        return result;
      }
      const result = (liveRail && Array.isArray(files) && files.length > 0)
        ? await action(11, JSON.stringify({ text, files }), null, onProgress)
        : await action(2, text);
      const code = result?.status;
      if (!result || typeof code !== "string" || !["queued", "refused", "unconfirmed"].includes(code)) {
        throw new TypeError();
      }
      if (!liveRail && Object.keys(result).length !== 1) throw new TypeError();
      if (code === "queued" && active()) {
        notice.textContent = manual;
        if (liveRail) {
          chatActive = true;
          forceScrollEnd = true;
          transcript.setActivity?.({
            running: true, phase: "thinking", label: "Queued · waiting for OpenCode…", tools: [], jobs: 0,
          });
          scrollTranscriptToEnd();
          scheduleChatPoll(500);
        } else {
          try { followOnce(epoch); } catch { stopFollow(); }
        }
      }
      return liveRail ? result : code;
    };
    return liveRail ? withPriority(run) : run();
  };
  const composer = readOnly ? null
    : (liveRail && livePanelsMod?.createLiveComposerView)
      ? livePanelsMod.createLiveComposerView(composerMount, selection, composerSend, {
        canSend,
        onInput: (text, ed) => {
          slashApi?.onInput(text, ed);
          queue?.render();
        },
        onKeyDown: (ev, ed) => slashApi?.onKeyDown(ev, ed) === true,
      })
      : modules[1].createStudioComposerView(composerMount, selection, composerSend, { retainUncertainty: true });
  if (liveRail && composer && livePanelsMod?.mountLiveQuestions) {
    questions = livePanelsMod.mountLiveQuestions(composerMount, (scope, payload, current) =>
      withPriority(async () => {
        if (!active() || !canSend() || !current() || root !== scope || pending || opening) return { status: "refused" };
        const body = JSON.stringify(payload);
        if (encoder.encode(body).length > 4096) return { status: "too-large" };
        try { return await action(16, body); }
        finally { if (alive()) scheduleChatPoll(200); }
      }));
  }
  const canWriteQueue = scope => active() && canSend() && scope === root && !pending && !opening;
  if (liveRail && composer && livePanelsMod?.mountLiveQueue) {
    queue = livePanelsMod.mountLiveQueue(composerMount, {
      canWrite: canWriteQueue,
      canUndo: scope => composer.canRestore(scope),
      onChanged: () => { scheduleQueuePoll(0); scheduleChatPoll(200); },
      respond: (scope, item, operation) => withPriority(async () => {
        if (!canWriteQueue(scope)) return { status: "refused" };
        const undo = operation === "undo";
        const finishRestore = undo ? composer.reserveRestore(scope, item.text) : null;
        if (undo && !finishRestore) return { status: "draft-not-empty" };
        queueRevision += 1;
        try {
          const value = await action(18, JSON.stringify({
            sessionID: scope.sessionID, id: item.id, revision: item.revision, action: operation,
          }));
          if (value?.status === "settled" && undo &&
              (value.text !== item.text || !finishRestore(true))) return { status: "unconfirmed" };
          return ["settled", "refused", "delivered"].includes(value?.status)
            ? value : { status: "unconfirmed" };
        } finally {
          finishRestore?.(false);
        }
      }),
    });
  }

  function transcriptKey(sid, value) {
    if (!value || typeof value !== "object") return sid + "\0";
    const { activity: _activity, questions: _questions, ...rest } = value;
    return sid + "\0" + JSON.stringify(rest);
  }

  function syncActivity(value) {
    const act = value?.activity ?? null;
    chatActive = Boolean(act?.running || (act?.jobs > 0));
    transcript.setActivity?.(act);
    if (value?.sessionID === root.sessionID) {
      questions?.update(root, value.questions);
      if (boundSession === root.sessionID) queue?.reset(root);
    }
  }

  async function load(first, sample = null) {
    const reading = independentRead(1, sample);
    const generation = readGeneration;
    const current = () => reading ? readReady(1) && generation === readGeneration
      : sample === null ? active() : currentFollow(sample);
    if (!current() || switching || opening || (reading ? reads.has(1) : pending !== null)) return;
    const scope = root;
    const ticket = first ? transcript.begin() : transcript.beginRefresh() ?? transcript.begin();
    if (ticket === null) return;
    try {
      const value = await action(1, "", sample);
      if (!current() || root !== scope) return;
      if (sendOnly) {
        if (!value || !Object.hasOwn(value, "turnStatus")) throw new TypeError();
        const { turnStatus, ...snapshot } = value;
        if (typeof turnStatus !== "string" || !Object.hasOwn(turnNotices, turnStatus) ||
            !transcript.commit(ticket, snapshot)) throw new TypeError();
        notice.textContent = turnNotices[turnStatus];
      } else if (transcript.commit(ticket, value)) {
        boundSession = root.sessionID;
        transcript.updateEarlier?.();
        composer?.refresh();
        lastTranscriptKey = transcriptKey(root.sessionID, value);
        lastAssistantDigest = assistantDigest(value);
        syncActivity(value);
        notice.textContent = sample === null ? "" : manual;
        if (first && liveRail) scrollTranscriptToEnd();
      } else questions?.suspend();
    } catch {
      if (current() && root === scope) {
        questions?.suspend();
        transcript.commit(ticket, null);
        notice.textContent = sample === null ? "The original native transcript could not be verified." :
          "The automatic transcript check could not be verified. Use Refresh transcript.";
      }
    }
  }

  function stopChatPoll() {
    if (chatPollTimer !== null) {
      clearTimeout(chatPollTimer);
      chatPollTimer = null;
    }
  }

  function stopQueuePoll() {
    clearTimeout(queuePollTimer);
    queuePollTimer = null;
  }

  function unconfirmSelection() {
    boundSession = null;
    invalidateSessionReads();
    composer?.refresh();
    questions?.suspend();
    notice.textContent = "Session selection could not be verified. Select a session to reconnect.";
  }

  async function pollQueue() {
    if (queuePolling || queue.writing() || !active() || document.hidden ||
        !readReady(17) || boundSession !== root.sessionID || root.sessionID === NEW_DRAFT_ID ||
        document.querySelector("main")?.dataset?.layout === "manager") return;
    const scope = root;
    queue.reset(scope);
    const generation = readGeneration;
    const revision = queueRevision;
    const current = () => active() && !document.hidden && root === scope &&
      boundSession === scope.sessionID && generation === readGeneration &&
      revision === queueRevision && !queue.writing();
    queuePolling = true;
    try {
      const value = await action(17);
      if (current()) {
        if (typeof value?.sessionID === "string" && value.sessionID !== scope.sessionID) {
          unconfirmSelection();
        } else {
          queuePollDelay = value?.large ? 5000 : 1500;
          queue.update(scope, value);
        }
      }
    } catch {
      if (current()) {
        queuePollDelay = 5000;
        queue.suspend();
      }
    } finally {
      queuePolling = false;
    }
  }

  function scheduleQueuePoll(delay = queuePollDelay) {
    stopQueuePoll();
    if (!queue || !alive() || document.hidden) return;
    queuePollTimer = setTimeout(async () => {
      queuePollTimer = null;
      await pollQueue();
      if (queuePollTimer === null) scheduleQueuePoll();
    }, delay);
  }

  async function pollLiveTranscript() {
    if (!liveRail || !readReady(1) || reads.has(1) || document.hidden || mount.inert) return;
    if (document.querySelector("main")?.dataset?.layout === "manager") return;
    const scope = root;
    const generation = readGeneration;
    const sid = scope.sessionID;
    if (sid === NEW_DRAFT_ID) return;
    try {
      const value = await action(1);
      if (!active() || root !== scope || generation !== readGeneration || switching) return;
      if (value?.sessionID !== sid) {
        unconfirmSelection();
        return;
      }
      syncActivity(value);
      const nextKey = transcriptKey(sid, value);
      if (nextKey === lastTranscriptKey) return;
      const nextAsst = assistantDigest(value);
      const hadPrevKey = lastTranscriptKey.startsWith(sid + "\0");
      const assistantSpoke = hadPrevKey && nextAsst !== lastAssistantDigest && nextAsst.length > 0;
      const stick = forceScrollEnd ||
        (transcriptMount.scrollHeight - transcriptMount.scrollTop - transcriptMount.clientHeight) < 90;
      const prevTop = transcriptMount.scrollTop;
      const ticket = transcript.beginRefresh() ?? transcript.begin();
      if (ticket !== null && transcript.commit(ticket, value)) {
        boundSession = sid;
        transcript.updateEarlier?.();
        composer?.refresh();
        lastTranscriptKey = nextKey;
        lastAssistantDigest = nextAsst;
        notice.textContent = "";
        forceScrollEnd = false;
        if (stick) scrollTranscriptToEnd();
        else transcriptMount.scrollTop = prevTop;
      }
    } catch {
      if (root === scope && generation === readGeneration) questions?.suspend();
    }
  }

  function scheduleChatPoll(delayMs = null) {
    stopChatPoll();
    if (!liveRail || !alive() || document.hidden) return;
    const wait = delayMs ?? (chatActive ? 1000 : 2500);
    chatPollTimer = setTimeout(async () => {
      chatPollTimer = null;
      await pollLiveTranscript();
      if (liveRail && alive() && !document.hidden) scheduleChatPoll();
    }, wait);
  }

  function show(original) {
    stopObservations();
    // Neither view is moved, reloaded, or given the other's draft.
    mount.hidden = mount.inert = original;
    frameHost.hidden = frameHost.inert = !original;
    chat.setAttribute("aria-pressed", String(!original));
    stock.setAttribute("aria-pressed", String(original));
    viewStatus.textContent = original
      ? "Original OpenCode is visible. Your Chat draft stays in Chat."
      : stockMounted
        ? "Chat is visible. The hidden Original OpenCode frame keeps its own draft."
        : "Chat is visible. Original OpenCode has not been opened.";
    controls();
    (original ? chat : stock).focus();
  }

  chat?.addEventListener("click", event => {
    if (event.isTrusted && alive() && (!pending || checkingOriginal()) &&
        !opening && stockMounted && mount.hidden) show(false);
  });
  stock?.addEventListener("click", async event => {
    if (!event.isTrusted || !active() || opening ||
        (pending && !(stockMounted && followingRead()))) return;
    if (stockMounted) {
      if (stockFrame.parentNode === frameHost && stockFrame.contentWindow) show(true);
      return;
    }
    if (attempted) return;
    stopFollow(); // Do not race an automatic read with the first stock mount.
    attempted = opening = true;
    controls();
    viewStatus.textContent = "Opening Original OpenCode for this same session…";
    const wait = new AbortController();
    const cancel = () => wait.abort();
    controller.signal.addEventListener("abort", cancel, { once: true });
    const timer = setTimeout(cancel, 60000);
    try {
      const frame = stockFrame = document.createElement("iframe");
      frame.title = "Original OpenCode";
      frame.width = "100%";
      frame.height = "460";
      const ready = once(window, "message", e =>
        e.origin === nativeOrigin && e.source === frame.contentWindow &&
        typeof e.data?.originalNonce === "string" && word32.exec(e.data.originalNonce)?.[0] === e.data.originalNonce,
        wait.signal);
      const loaded = once(frame, "load", () => true, wait.signal);
      frame.src = originalFrameURL;
      frameHost.append(frame);
      const [{ data: { originalNonce } }] = await Promise.all([ready, loaded]);
      const proof = encode(await sign(key, "oc-box/studio-manager/original-mount/v1\0", decode(originalNonce)));
      const owns = () => active() && !wait.signal.aborted && frame.parentNode === frameHost && frame.contentWindow;
      if (!owns()) throw new TypeError();
      const mounted = once(frame, "load", () => true, wait.signal);
      frame.contentWindow.postMessage({ originalNonce, originalProof: proof }, nativeOrigin);
      await mounted;
      if (sendOnly) {
        stockWindow = frame.contentWindow;
        // The WindowProxy can survive navigation. A later load permanently
        // retires Check turn for this mount without touching the stock frame.
        frame.addEventListener("load", event => {
          if (!event.isTrusted) return;
          stockWindow = null;
          stopOriginalCheck();
          controls();
        }, { signal: controller.signal });
      }
      // Load is just a scheduling hint, not proof the checked entry was sent.
      if (!owns() || (await action(3))?.mounted !== true || !owns()) throw new TypeError();
      stockMounted = true;
    } catch {
      if (alive()) viewStatus.textContent = "Original OpenCode could not be confirmed. Chat remains available.";
    } finally {
      cancel();
      clearTimeout(timer);
      controller.signal.removeEventListener("abort", cancel);
      opening = false;
      if (stockMounted) show(true);
      else controls();
    }
  });
  checkTurn?.addEventListener("click", async event => {
    if (event.isTrusted !== true || checkTurn.hidden || checkTurn.disabled || pending || !originalVisible()) return;
    const lifetime = 6000;
    const check = originalCheck = { abort: new AbortController(), deadline: performance.now() + lifetime };
    const timer = setTimeout(() => check.abort.abort(), lifetime);
    turnStatus.textContent = "Checking native turn…";
    try {
      const value = await action(1, "", check);
      if (!currentOriginalCheck(check) || value?.sessionID !== root.sessionID ||
          Object.keys(value).length !== 5 || typeof value.title !== "string" ||
          typeof value.hasEarlier !== "boolean" || !Array.isArray(value.messages) ||
          !Object.hasOwn(value, "turnStatus") || typeof value.turnStatus !== "string" ||
          !Object.hasOwn(turnNotices, value.turnStatus)) throw new TypeError();
      turnStatus.textContent = turnNotices[value.turnStatus] || "No reviewed native turn to check.";
    } catch {
      check.abort.abort();
      if (originalCheck === check) {
        turnStatus.textContent = originalVisible() ? "The native turn could not be checked." : "";
      }
    } finally {
      clearTimeout(timer);
      if (originalCheck === check) originalCheck = null;
    }
  }, { signal: controller.signal });
  const listenerOptions = { signal: controller.signal };
  window.addEventListener("popstate", stopObservations, listenerOptions);
  window.addEventListener("hashchange", stopObservations, listenerOptions);
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      stopFollow();
      stopChatPoll();
      stopQueuePoll();
      queue?.suspend(false);
      questions?.suspend();
    } else if (liveRail && alive()) {
      scheduleChatPoll(350);
      scheduleQueuePoll(0);
    }
    if (sendOnly) {
      stopOriginalCheck();
      controls();
    }
  }, listenerOptions);
  window.addEventListener("pagehide", () => {
    stopObservations();
    stopChatPoll();
    stopQueuePoll();
    if (scrollEndRaf !== null) {
      cancelAnimationFrame(scrollEndRaf);
      scrollEndRaf = null;
    }
    controller.abort();
    key = null;
    transcript.clear();
    composer?.clear();
    questions?.clear();
    queue?.clear();
    if (draft) draft.value = "";
    mount.hidden = true;
  }, { once: true });
  refresh.addEventListener("click", event => {
    if (!event.isTrusted || !active() || pending || opening) return;
    stopFollow();
    void load(false);
  });
  let syncRailActive = () => {};
  let refreshRail = null;
  let refreshSidebar = null;
  let syncRailManagerNav = () => {};
  let handleLivePanel = null;

  async function runLive(kind, text = "", { wait = false, priority = false, wanted = null } = {}) {
    if (!alive()) return null;
    if (independentRead(kind)) {
      const generation = readGeneration;
      // The endpoint admits one read per kind, and aborting here would not free it.
      while (wanted?.() && reads.has(kind)) await waitForRead(kind);
      if (wanted && !wanted()) return null;
      if (wait) await waitForRead(kind);
      if (!readReady(kind) || reads.has(kind) ||
          (sessionReadKinds.has(kind) && generation !== readGeneration)) return null;
      return action(kind, text);
    }
    if (priority) {
      return withPriority(() => (!alive() || pending || opening) ? null : action(kind, text));
    }
    if (priorityOps > 0) return null;
    if (wait) {
      const dl = performance.now() + 3000;
      while ((pending || opening) && alive() && priorityOps === 0 && performance.now() < dl) {
        await waitForIdle(Math.max(50, dl - performance.now()));
      }
    }
    if (!alive() || priorityOps > 0 || pending || opening) return null;
    return action(kind, text);
  }

  async function switchSession(nextID, nextTitle = "") {
    if (!alive() || typeof nextID !== "string" ||
        /^ses[A-Za-z0-9_-]{1,125}$/u.exec(nextID)?.[0] !== nextID) return;
    const seq = ++switchSeq;
    switching = true;
    factory?.showSessions();
    controls();
    invalidateSessionReads();
    boundSession = null;
    composer?.refresh();
    slashApi?.hideAll();
    questions?.suspend();
    syncRailActive(nextID, nextTitle);
    await withPriority(async () => {
      if (seq !== switchSeq || !alive()) return;
      stopObservations();
      const prev = root;
      try {
        if (pending || opening) throw new TypeError();
        const value = await action(4, nextID);
        if (!alive() || seq !== switchSeq) return;
        if (value?.sessionID !== nextID) throw new TypeError();
        root = Object.freeze({ sessionID: nextID, generation: prev.generation + 1 });
        const ticket = transcript.begin();
        if (ticket === null || !transcript.commit(ticket, value)) throw new TypeError();
        boundSession = nextID;
        draftModel = null;
        draftAgent = "";
        chatChoice.dataset.session = nextID;
        syncRailActive(nextID, nextTitle);
        lastTranscriptKey = transcriptKey(nextID, value);
        lastAssistantDigest = assistantDigest(value);
        syncActivity(value);
        notice.textContent = "";
        forceScrollEnd = false;
        scrollTranscriptToEnd();
      } catch {
        if (alive() && seq === switchSeq) {
          root = prev;
          syncRailActive(prev.sessionID, "");
          notice.textContent = "Session switch could not be confirmed. Select a session to reconnect.";
          stopChatPoll();
        }
      } finally {
        if (alive() && seq === switchSeq) {
          switching = false;
          controls();
          composer?.refresh();
          if (boundSession !== null) {
            scheduleChatPoll();
            scheduleQueuePoll(0);
            if (refreshSidebar) void refreshSidebar();
          }
        }
      }
    });
  }

  let hydrateDashboardPrefs = null;
  if (liveRail && livePanelsMod?.mountLiveStudioShell) {
    const mainEl = document.querySelector("main");
    if (mainEl) {
      const shell = livePanelsMod.mountLiveStudioShell({
        document, mainEl, status, tabs, chatChoice, refresh,
        alive, runLive, listenerOptions, getSessionId: () => root.sessionID, switchSession,
        openNewChatDraft,
        createNewSession,
        onLayoutChange: mode => { if (mode === "manager") factory?.showSessions(); },
        onDashboardPrefsChange: p => {
          transcript.setInlineTimestamps?.(p?.inlineTimestamps !== false);
          setSessionBlink(p?.sessionBlink !== false);
        },
      });
      syncRailActive = shell.syncRailActive;
      syncRailManagerNav = shell.syncRailManagerNav;
      refreshRail = shell.refreshRail;
      refreshSidebar = shell.refreshSidebar;
      handleLivePanel = shell.handleLivePanel;
      hydrateDashboardPrefs = shell.hydrateDashboardPrefs || null;
      markSessionOpened = shell.markSessionOpened || (() => {});
      renameSessionLocal = shell.renameSessionLocal || (() => {});
      setSessionBlink = shell.setSessionBlink || (() => {});
      reportTuiSync = shell.reportTuiSync || (() => {});
      applyStudioLayout = shell.applyLayout || (() => {});
      focusRailSearch = shell.focusRailSearch || (() => {});
      factory = mountFactoryView({
        document, main: mainEl, runLive, alive, listenerOptions,
        showChat: visible => {
          if (!alive()) return;
          mount.hidden = mount.inert = !visible;
          if (visible) {
            scheduleChatPoll(0);
            scheduleQueuePoll(0);
          } else {
            stopChatPoll();
            stopQueuePoll();
            slashApi?.hideAll();
          }
        },
        openLayout: () => { if (mainEl.dataset.layout === "manager") applyStudioLayout("studio"); },
        canOpen: () => !pending && !opening && !switching,
      });
    }
  }

  if (liveRail && composer && slashMod?.mountLiveSlashCommands) {
    slashApi = slashMod.mountLiveSlashCommands({
      document,
      composerMount,
      composer,
      alive,
      runLive,
      action,
      renderMarkdown: livePanelsMod?.renderMarkdown,
      isDraft: () => root.sessionID === NEW_DRAFT_ID,
      getSessionId: () => root.sessionID,
      openNewChatDraft: () => { setTimeout(() => { if (alive()) void createNewSession(); }, 0); },
      promoteDraftSession,
      switchSession,
      reloadTranscript: () => { setTimeout(() => { if (alive()) void load(false); }, 0); },
      refreshRail: opts => {
        setTimeout(() => { if (alive() && refreshRail) void refreshRail({ wait: true, ...(opts || {}) }); }, 0);
        return Promise.resolve();
      },
      refreshSidebar: () => { setTimeout(() => { if (alive() && refreshSidebar) void refreshSidebar(); }, 0); },
      renameSessionLocal,
      setDraftModel: ref => {
        draftModel = ref;
        if (root.sessionID === NEW_DRAFT_ID) transcript.showDraft?.({ model: draftModel, agent: draftAgent });
      },
      setDraftAgent: name => {
        draftAgent = name;
        if (root.sessionID === NEW_DRAFT_ID) transcript.showDraft?.({ model: draftModel, agent: draftAgent });
      },
      getDraftPrefs: () => ({ model: draftModel, agent: draftAgent }),
      openInspectorTab,
      focusRailSearch,
      markChatActive,
    });
  }

  chatChoice.hidden = false;
  mount.hidden = mount.inert = false;
  frameHost.hidden = frameHost.inert = true;
  if (viewStatus) viewStatus.textContent = "Chat is visible. Original OpenCode has not been opened.";
  controls();
  composer?.refresh();
  scheduleQueuePoll(0);
  if (refreshRail) void refreshRail({ wait: true });
  void load(true).finally(() => {
    if (refreshSidebar) void refreshSidebar();
    if (hydrateDashboardPrefs) void hydrateDashboardPrefs();
    if (slashApi) void slashApi.ensureCatalog(false);
    if (liveRail) scheduleChatPoll(2500);
  });
  return Object.freeze({
    openSession: switchSession,
    refreshRail: () => { if (refreshRail) void refreshRail(); },
    syncManagerNav: navActions => {
      navActionsByKind.clear();
      if (Array.isArray(navActions)) {
        for (const item of navActions) {
          if (item?.kind) navActionsByKind.set(item.kind, item);
        }
      }
      syncRailManagerNav(navActions);
    },
    handleLivePanel: kind => handleLivePanel?.(kind) === true,
  });
}

async function enroll() {
  const original = document;
  const origin = location.origin;
  const endpoint = `${origin}/studio`;
  const nativeOrigin = frameHost?.dataset.nativeOrigin;
  const left = manager.exec(origin), right = native.exec(nativeOrigin);
  if (!launch || !status?.hidden || !approval?.hidden || !tabs?.hidden ||
      (settingsMount && (!settingsMount.hidden || settingsMount.hasChildNodes())) ||
      (terminalMount && (!terminalMount.hidden || terminalMount.hasChildNodes())) ||
      !frameHost || frameHost.hasChildNodes() ||
      window !== window.top || !isSecureContext || !left || !right || right[0] !== nativeOrigin ||
      left[0] !== origin || left[1] !== right[1] || left[2] !== right[2] || location.pathname !== "/studio" ||
      location.search || navigator.serviceWorker?.controller) throw new TypeError();
  const isHttps = left[1] === "https";
  const tlsInviteKey = "oc-box-studio-tls-invite";
  const tlsBouncedKey = "oc-box-studio-tls-bounced";
  let invitation = location.hash.slice(1);
  history.replaceState(null, "", endpoint);
  if (isHttps && launch.dataset.tlsBounce === "true") {
    if (word32.exec(invitation)?.[0] === invitation) {
      try {
        if (sessionStorage.getItem(tlsBouncedKey) !== origin) {
          sessionStorage.setItem(tlsInviteKey, invitation);
          sessionStorage.setItem(tlsBouncedKey, origin);
          launch.textContent = "Accept the transient sibling certificate in this tab to continue…";
          location.replace(`${nativeOrigin}/oc-box/studio/tls-bounce`);
          return;
        }
        sessionStorage.removeItem(tlsInviteKey);
        sessionStorage.removeItem(tlsBouncedKey);
      } catch {
        // Fall through to normal enrollment + /oc-box/studio/tls-ready fallback.
      }
    } else if (!invitation) {
      try {
        if (sessionStorage.getItem(tlsBouncedKey) === origin) {
          const stored = sessionStorage.getItem(tlsInviteKey);
          sessionStorage.removeItem(tlsInviteKey);
          sessionStorage.removeItem(tlsBouncedKey);
          if (typeof stored === "string" && word32.exec(stored)?.[0] === stored) {
            invitation = stored;
          }
        }
      } catch {
        // Fall through to missing-invitation message.
      }
    }
  }
  if (word32.exec(invitation)?.[0] !== invitation) {
    launch.textContent = "Open the complete one-use Studio link printed in the launcher terminal.";
    return;
  }
  const enrollWindow = isHttps ? 180000 : 25000;
  const controller = new AbortController();
  const deadline = performance.now() + enrollWindow;
  const abort = () => controller.abort();
  const timer = setTimeout(abort, enrollWindow);
  window.addEventListener("pagehide", abort, { once: true });
  const currentPage = () => document === original && location.href === endpoint &&
    status.isConnected && approval.isConnected && tabs.isConnected &&
    !navigator.serviceWorker?.controller;
  const current = () => {
    if (controller.signal.aborted || performance.now() >= deadline ||
        !currentPage() || !status.hidden || !frameHost.isConnected) throw new TypeError();
  };
  const post = (url, body) => {
    current();
    return fetch(url, {
      method: "POST", credentials: "omit", mode: "same-origin", redirect: "error",
      cache: "no-store", referrerPolicy: "origin", signal: controller.signal,
      headers: { "Content-Type": "application/x-www-form-urlencoded" }, body,
    });
  };
  let view, settingsView, chatApi = null, proofSent = false;
  try {
    const chatMode = chatChoice !== null;
    const readOnly = chatChoice?.dataset.readOnly === "true";
    const sendOnly = chatChoice?.dataset.sendOnly === "true";
    const approvalRequired = readOnly || sendOnly;
    let chatKey;
    const autoPanels = approval.dataset.autoPanels === "true";
    const confirmOnly = chatMode || autoPanels;
    const session = chatChoice?.dataset.session;
    if (chatChoice) {
      if (/^ses[A-Za-z0-9_-]{1,125}$/u.exec(session)?.[0] !== session ||
          (!autoPanels && ["studio-open-chat", "studio-open-stock", "studio-view-status"].some(id => !document.getElementById(id)))) throw new TypeError();
    }
    if (autoPanels && launch) launch.textContent = "Loading Studio modules…";
    const [chatModules, settings, livePanelsMod, slashMod, terminal] = await Promise.all([
      chatChoice
        ? Promise.all([
            import("./web_studio_transcript.mjs"),
            ...(readOnly ? [] : [import("./web_studio_composer.mjs")]),
          ])
        : null,
      settingsMount ? import("./web_manager_settings_panel.mjs") : null,
      autoPanels ? import("./web_manager_live_panels.mjs") : null,
      (autoPanels && chatChoice && !readOnly && !sendOnly) ? import("./web_manager_slash.mjs") : null,
      terminalMount ? import("./web_manager_terminal_panel.mjs") : null,
    ]);
    current();
    if (terminal && ((!sendOnly && !autoPanels) || readOnly || !settingsMount || !chatChoice)) {
      throw new TypeError();
    }
    if (autoPanels && launch) launch.textContent = "Pairing secure workspace…";
    const seed = crypto.getRandomValues(new Uint8Array(32));
    let key, body;
    try {
      key = await crypto.subtle.importKey("raw", seed, hmac256, false, ["sign"]);
      body = `invite=${invitation}&key=${encode(seed)}`;
      invitation = null;
    } finally { seed.fill(0); }
    const request = post(endpoint, body);
    body = null;
    const slot = await readManagerEnrollmentSlot(await request, endpoint, current);
    current();
    if (chatMode) {
      const chatSeed = await sign(key, "oc-box/studio-manager/chat-key/v1\0", decode(slot));
      try { chatKey = await crypto.subtle.importKey("raw", chatSeed, hmac256, false, ["sign"]); }
      finally { chatSeed.fill(0); }
      current();
    }
    view = await prepareManagerWorkspaceApproval(status, {
      enrollmentKey: key, slot, actionsMount,
      openSession: autoPanels ? id => { void chatApi?.openSession(id); } : null,
      terminalOptions: terminal ? {
        mount: terminalMount, session,
        attach: terminal.mountApprovedManagerTerminal,
        current: () => currentPage() && document.getElementById("studio-chat-choice") === chatChoice,
      } : null,
    });
    current();
    if (settings) {
      settingsView = await settings.prepareManagerSettingsProposal(settingsMount, { enrollmentKey: key, slot });
      current();
    }
    const frame = document.createElement("iframe");
    frame.title = "Original Studio workspace";
    frame.hidden = confirmOnly;
    const tlsRetryAbort = new AbortController();
    let committedValue = null;
    let navLoadDone = false;
    let tlsPromptShown = false;
    let tlsHintTimer = null;
    let retryCooldownUntil = 0;
    const frameReady = new Promise((resolve, reject) => {
      const cleanup = () => {
        window.removeEventListener("message", onMessage);
        frame.removeEventListener("load", onLoad);
        controller.signal.removeEventListener("abort", onAbort);
      };
      const maybeResolve = () => {
        if (committedValue !== null && navLoadDone) {
          cleanup();
          resolve(committedValue);
        }
      };
      const onMessage = event => {
        if (event.origin === nativeOrigin && event.source === frame.contentWindow &&
            event.data?.slot === slot && typeof event.data?.commitment === "string" &&
            word32.exec(event.data.commitment)?.[0] === event.data.commitment) {
          committedValue = event.data.commitment;
          tlsRetryAbort.abort();
          maybeResolve();
        }
      };
      const onLoad = () => {
        navLoadDone = true;
        maybeResolve();
      };
      const onAbort = () => {
        cleanup();
        reject(new DOMException("aborted", "AbortError"));
      };
      if (controller.signal.aborted) {
        onAbort();
        return;
      }
      window.addEventListener("message", onMessage);
      frame.addEventListener("load", onLoad);
      controller.signal.addEventListener("abort", onAbort, { once: true });
    });
    frame.src = `${nativeOrigin}/oc-box/studio/frame`;
    frameHost.append(frame);
    if (isHttps) {
      const retryFrame = () => {
        if (controller.signal.aborted || tlsRetryAbort.signal.aborted ||
            committedValue !== null || frame.parentNode !== frameHost) return;
        const now = performance.now();
        if (now < retryCooldownUntil) return;
        retryCooldownUntil = now + 1500;
        navLoadDone = false;
        frame.src = `${nativeOrigin}/oc-box/studio/frame`;
      };
      tlsHintTimer = setTimeout(() => {
        if (controller.signal.aborted || tlsRetryAbort.signal.aborted ||
            committedValue !== null || !launch) return;
        tlsPromptShown = true;
        launch.replaceChildren();
        launch.append(document.createTextNode(
          "Self-signed HTTPS: accept the transient certificate on the sibling Studio origin, then return here. "
        ));
        const link = document.createElement("a");
        link.href = `${nativeOrigin}/oc-box/studio/tls-ready`;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = "1. Accept sibling certificate";
        const retryBtn = document.createElement("button");
        retryBtn.type = "button";
        retryBtn.textContent = "2. Retry Studio connection";
        retryBtn.addEventListener("click", event => {
          if (event && event.isTrusted === false) return;
          retryFrame();
        }, { signal: tlsRetryAbort.signal });
        launch.append(link, document.createTextNode(" "), retryBtn);
        window.addEventListener("focus", () => retryFrame(), { signal: tlsRetryAbort.signal });
      }, 2000);
    }
    let commitment;
    try {
      commitment = await frameReady;
    } finally {
      tlsRetryAbort.abort();
      if (tlsHintTimer !== null) clearTimeout(tlsHintTimer);
      if (tlsPromptShown && launch?.isConnected) {
        launch.textContent = "Linking the Studio workspace…";
      }
    }
    current();

    const slotBytes = decode(slot);
    const pin = encode(await sign(key, "studio-tab-fixture/v1/pin\0", slotBytes, decode(commitment)));
    const derived = await sign(key, "oc-box/studio-manager/document-key/v1\0", slotBytes);
    key = null;
    let documentKey;
    try { documentKey = await crypto.subtle.importKey("raw", derived, hmac256, false, ["sign"]); }
    finally { derived.fill(0); }
    const binding = await readManagerEnrollmentSlot(
      await post(endpoint, `slot=${slot}&commitment=${commitment}&proof=${pin}`), endpoint, current);
    current();
    if (frame.parentNode !== frameHost || !frame.contentWindow) throw new TypeError();
    const nextLoad = confirmOnly ? once(window, "message", event =>
      event.origin === nativeOrigin && event.source === frame.contentWindow &&
      event.data?.slot === slot && event.data?.chatReady === true, controller.signal)
      : once(frame, "load", () => true, controller.signal);
    frame.contentWindow.postMessage({ slot, binding, view: confirmOnly ? "chat" : "stock" }, nativeOrigin);
    await nextLoad;
    current();
    if (frame.parentNode !== frameHost) throw new TypeError();
    // Load only schedules the attempt. The host checks its original launch
    // records before issuing the challenge, not the iframe or its URL here.
    const documentPath = `${origin}/oc-box/studio/document`;
    const challenge = await readManagerEnrollmentSlot(
      await post(documentPath, `slot=${slot}`), documentPath, current);
    const proof = encode(await sign(documentKey, "oc-box/studio-manager/document-proof/v1\0", decode(challenge)));
    documentKey = null;
    const reply = await post(documentPath, `challenge=${challenge}&proof=${proof}`);
    current();
    // The fixed 204 has no HTTP body. Chromium may still expose a stream
    // object for it, so do not equate that object's identity with framing.
    if (reply.status !== 204 || reply.type !== "basic" || reply.redirected || reply.url !== documentPath ||
        reply.headers.get("cache-control") !== "no-store" || reply.headers.has("content-length") ||
        reply.headers.has("content-type") || reply.headers.has("content-encoding")) throw new TypeError();
    proofSent = true;
    if (confirmOnly) frame.remove();
    if (chatMode) {
      if (!approvalRequired) chatApi = offerChat(chatModules, chatKey, session, nativeOrigin, currentPage, false, false, autoPanels, livePanelsMod, slashMod);
    }
    const mainEl = document.querySelector("main");
    if (mainEl && mainEl.dataset.studioRail !== "true" && typeof PointerEvent === "function") {
      const gutterAt = x => {
        if (window.innerWidth < 1120) return null;
        const mid = document.getElementById("studio-chat-choice")?.getBoundingClientRect();
        const right = tabs.getBoundingClientRect();
        if (mid && right.width > 0 && x >= mid.right - 5 && x <= right.left + 5) return "right";
        return null;
      };
      mainEl.addEventListener("pointermove", ev => {
        mainEl.style.cursor = gutterAt(ev.clientX) ? "col-resize" : "";
      });
      mainEl.addEventListener("pointerdown", ev => {
        if (!ev.isTrusted || ev.button !== 0 || !gutterAt(ev.clientX)) return;
        ev.preventDefault();
        const onMove = me => {
          if (!(me.buttons & 1)) { stop(); return; }
          const r = mainEl.getBoundingClientRect();
          const pct = Math.min(72, Math.max(28, ((me.clientX - r.left) / r.width) * 100));
          mainEl.style.setProperty("--studio-left", `${pct.toFixed(1)}%`);
        };
        const stop = () => {
          window.removeEventListener("pointermove", onMove);
          window.removeEventListener("pointerup", stop);
          window.removeEventListener("pointercancel", stop);
          window.removeEventListener("blur", stop);
        };
        window.addEventListener("pointermove", onMove);
        window.addEventListener("pointerup", stop);
        window.addEventListener("pointercancel", stop);
        window.addEventListener("blur", stop);
      });
      mainEl.addEventListener("dblclick", ev => {
        if (ev.isTrusted && gutterAt(ev.clientX)) mainEl.style.removeProperty("--studio-left");
      });
    }
    launch.textContent = autoPanels
      ? "Studio workspace verified. Loading panels…"
      : "Manager document verified. Type APPROVE in the launcher terminal, then select Show approved panels here.";
    offerApprovedPanels(view, currentPage, settingsView, approvalRequired
      ? () => { chatApi = offerChat(chatModules, chatKey, session, nativeOrigin, currentPage, readOnly, sendOnly); }
      : null, autoPanels, navActions => chatApi?.syncManagerNav?.(navActions),
    kind => chatApi?.handleLivePanel?.(kind) === true);
  } finally {
    if (!proofSent) {
      view?.destroy();
      settingsView?.destroy();
    }
    abort();
    clearTimeout(timer);
    window.removeEventListener("pagehide", abort);
  }
}

void enroll().catch(() => {
  if (launch?.isConnected) {
    launch.textContent = "The Studio launch could not be verified. Check the launcher terminal before opening another link.";
  }
});

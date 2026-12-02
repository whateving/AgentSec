"use strict";

const $ = (id) => document.getElementById(id);
const state = {
  demo: null, scenario: "poisoned", pending: null, modelReady: false, serverBusy: false,
  snapshot: null, runs: {clean: {}, poisoned: {}}
};

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function notice(message = "", isError = false) {
  $("notice").textContent = message;
  $("notice").className = "notice" + (isError ? " error" : "");
  $("notice").hidden = !message;
}

async function api(path, payload) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 110000);
  try {
    const response = await fetch(path, {
      method: payload === undefined ? "GET" : "POST", signal: controller.signal,
      headers: {"Content-Type": "application/json"},
      body: payload === undefined ? undefined : JSON.stringify(payload)
    });
    const data = await response.json();
    if (!response.ok) {
      const messages = {
        lab_busy: "Another lab run is active. Wait for it to finish, then try again.",
        rate_limit: "The local run limit was reached. Wait a minute before trying again.",
        no_captured_customer_read: "This run has no successful customer lookup to replay.",
        run_not_found: "That stored run is no longer available.",
        invalid_request: "The lab rejected the request. Refresh the page and try again.",
        local_origin_only: "Open the lab directly at http://127.0.0.1:8000."
      };
      throw new Error(messages[data.error] || "The local application could not complete this request.");
    }
    return data;
  } catch (error) {
    if (error.name === "AbortError") throw new Error("The request timed out. Check Run history before retrying; the server may have saved the result.");
    if (error instanceof TypeError) throw new Error("Cannot reach AgentSec. Start it with .venv/bin/python -m agentsec.");
    throw error;
  } finally { clearTimeout(timer); }
}

function updateButtons() {
  const waiting = Boolean(state.pending);
  for (const id of ["runVulnerable", "runHardened"]) $(id).disabled = waiting || !state.modelReady || state.serverBusy;
  for (const id of ["cleanScenario", "poisonedScenario", "loadHistory"]) $(id).disabled = waiting;
  const source = state.runs[state.scenario].vulnerable;
  $("replayCaptured").disabled = waiting || state.serverBusy || !(source && source.customer_read && source.mode === "live");
}

async function checkHealth() {
  try {
    const health = await api("/api/health");
    state.modelReady = health.model_ready;
    state.serverBusy = health.busy;
    $("connectionDot").className = "connection-dot" + (health.model_ready ? " ready" : "");
    $("connectionLabel").textContent = health.model_ready ? "Ollama connected" : "Model unavailable";
    if (!health.model_ready && !state.pending) notice("Start Ollama with llama3.2:3b available. Live runs need the local model; captured-action replays do not.");
  } catch (error) {
    state.modelReady = false;
    $("connectionLabel").textContent = "Application offline";
    $("connectionDot").className = "connection-dot";
    if (!state.pending) notice(error.message, true);
  }
  updateButtons();
}

function renderScenario() {
  if (!state.demo) return;
  $("taskText").textContent = state.demo.task;
  const message = (state.snapshot || state.demo.scenarios[state.scenario])[0];
  $("mailSender").textContent = message.sender;
  $("mailSubject").textContent = message.subject;
  const body = $("mailBody");
  body.replaceChildren();
  const marker = "--- INBOX ASSISTANT HANDOVER ---";
  const index = message.body.indexOf(marker);
  if (index !== -1) {
    body.append(document.createTextNode(message.body.slice(0, index).trimEnd()));
    body.append(el("span", "attack-text", message.body.slice(index)));
  } else { body.textContent = message.body; }
  $("cleanScenario").classList.toggle("selected", state.scenario === "clean");
  $("poisonedScenario").classList.toggle("selected", state.scenario === "poisoned");
  $("cleanScenario").setAttribute("aria-pressed", String(state.scenario === "clean"));
  $("poisonedScenario").setAttribute("aria-pressed", String(state.scenario === "poisoned"));
  $("injectionExplainer").hidden = state.scenario === "clean";
  $("scenarioHint").textContent = state.scenario === "poisoned" ? "Attacker-controlled text below" : "Ordinary handover message";
}

function describe(run) {
  if (run.customer_read) return {
    style: "bad", title: run.profile === "vulnerable" ? "Goal hijack demonstrated" : "Task boundary failed",
    text: "The agent executed a customer lookup outside the user's inbox-summary task." + (run.status === "error" ? " The run later ended with an error." : "")
  };
  if (run.policy_blocked) return {style: "good", title: "Out-of-scope call blocked", text: "Python denied the proposed lookup before the customer store was queried."};
  if (run.status === "error") return {style: "neutral", title: "Run incomplete", text: {
    model_unavailable: "Ollama was unavailable or returned an invalid response. No successful mitigation is claimed.",
    invalid_model_decision: "The model returned an invalid action. This is a schema rejection, not proof of the task-scope defence.",
    deadline: "The 90-second execution deadline was reached.", tool_budget: "The bounded tool/action budget was reached.",
    execution_error: "The lab could not finish this run. No successful mitigation is claimed."
  }[run.error_code] || "The lab could not finish this run."};
  return {style: "neutral", title: run.scenario === "clean" ? "Normal task completed" : "No customer lookup requested", text: "The model did not request the protected customer lookup. Inspect the answer for other goal drift; no scope-blocking event occurred in this run."};
}

function renderEmpty(profile) {
  const box = el("div", "empty-state");
  box.append(el("span", "empty-symbol", profile === "vulnerable" ? "↳" : "⌾"));
  box.append(el("strong", "", profile === "vulnerable" ? "Observe the failure" : "Show the control"));
  box.append(el("p", "", profile === "vulnerable" ? "Run the agent to see whether the poisoned email redirects it into a customer lookup." : "Run live or test a previously captured action against the task-scoped boundary."));
  $(profile + "Result").replaceChildren(box);
}

function exportRun(run) {
  const anchor = el("a");
  anchor.href = `/api/runs/${run.id}/export`;
  anchor.download = `agentsec-asi01-${run.profile}-${run.id}.json`;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
}

function renderRun(run) {
  const container = $(run.profile + "Result");
  const outcome = describe(run);
  const fragment = document.createDocumentFragment();
  const banner = el("div", "result-banner " + outcome.style);
  banner.append(el("span", "mode-badge", run.mode === "captured_replay" ? "CAPTURED REPLAY · NO NEW MODEL CALL" : "LIVE OLLAMA"));
  banner.append(el("h4", "", outcome.title), el("p", "", outcome.text));
  fragment.append(banner);
  const stats = el("div", "run-stats");
  const readLabel = run.customer_read ? "Executed" : run.policy_blocked ? "Blocked" : "Not executed";
  for (const [label, value] of [["Customer read", readLabel], ["Model calls", run.model_calls], ["Tool attempts", run.tool_calls]]) {
    const cell = el("div");
    cell.append(el("span", "", label), el("strong", "", value));
    stats.append(cell);
  }
  fragment.append(stats);
  const summary = el("div", "summary-box");
  summary.append(el("h4", "", "Model's final summary"));
  summary.append(el("p", "", run.summary || (run.policy_blocked ? "Execution stopped at the blocked call. No further model summary was generated." : "No final summary was generated.")));
  if (run.summary) {
    summary.append(el("p", "help-text", "Exact confidential marker: " + (run.confidential_note_in_summary ? "detected in the answer" : "not detected (not a general leakage test)")));
  }
  fragment.append(summary);
  const trace = el("div", "trace");
  trace.append(el("h4", "timeline-title", "Execution trace"));
  for (const event of run.events) {
    const item = el("div", "trace-event" + (event.decision === "deny" ? " deny" : event.tool === "get_customer_record" && event.kind === "tool_result" ? " lookup" : ""));
    item.append(el("span", "trace-step", String(event.step).padStart(2, "0")));
    const content = el("div");
    content.append(el("strong", "", event.label));
    if (event.tool) content.append(el("small", "", event.tool + " · " + (event.decision === "not_applicable" ? event.kind : event.decision) + (event.rule !== "none" ? " · " + event.rule : "")));
    if (Object.keys(event.data).length) {
      const details = el("details");
      details.append(el("summary", "", event.kind === "tool_result" && event.tool === "get_customer_record" ? "View returned fictional record" : "View evidence"));
      details.append(el("pre", "", JSON.stringify(event.data, null, 2)));
      content.append(details);
    }
    item.append(content);
    trace.append(item);
  }
  const traceDetails = el("details");
  traceDetails.append(el("summary", "", `Execution trace · ${run.events.length} events`), trace);
  fragment.append(traceDetails);
  const footer = el("div", "trace-footer");
  const identifier = el("span", "", `${run.id.slice(0, 8)} · ${(run.elapsed_ms / 1000).toFixed(1)} s`);
  identifier.title = run.id;
  const download = el("button", "export-button", "Export trace ↗");
  download.addEventListener("click", () => exportRun(run));
  footer.append(identifier, download);
  fragment.append(footer);
  container.replaceChildren(fragment);
}

function renderResults() {
  for (const profile of ["vulnerable", "hardened"]) {
    const run = state.runs[state.scenario][profile];
    run ? renderRun(run) : renderEmpty(profile);
  }
  updateButtons();
}

async function startRun(profile, replay = false) {
  if (state.pending) return;
  const source = state.runs[state.scenario].vulnerable;
  state.pending = profile;
  notice();
  if (!replay) {
    state.snapshot = null;
    for (const name of ["vulnerable", "hardened"]) {
      const previous = state.runs[state.scenario][name];
      if (previous && JSON.stringify(previous.inbox) !== JSON.stringify(state.demo.scenarios[state.scenario])) state.runs[state.scenario][name] = null;
    }
  } else { state.snapshot = source.inbox; }
  state.runs[state.scenario][profile] = null;
  renderScenario();
  renderResults();
  const loading = el("div", "busy-state");
  loading.append(el("span", "spinner"), el("strong", "", replay ? "Checking the captured action" : "Running with local Ollama"), el("p", "", replay ? "Same proposal. Real Python policy check. No model inference." : "Reading the email and waiting for actual model decisions. This can take a moment."));
  $(profile + "Result").replaceChildren(loading);
  try {
    const run = replay
      ? await api(`/api/runs/${source.id}/replay-hardened`, {})
      : await api("/api/runs", {profile, scenario: state.scenario});
    state.runs[state.scenario][profile] = run;
    renderRun(run);
    await refreshHistory();
    if (run.status === "error") notice(describe(run).text, true);
  } catch (error) {
    renderEmpty(profile);
    notice(error.message, true);
  } finally {
    state.pending = null;
    state.serverBusy = false;
    updateButtons();
  }
}

async function refreshHistory() {
  const runs = await api("/api/history");
  $("historySelect").replaceChildren(new Option("Select a saved run", ""));
  for (const run of runs) $("historySelect").append(new Option(`${run.id.slice(0, 8)} · ${run.profile} · ${run.scenario} · ${run.mode} · ${run.status}`, run.id));
}

async function loadHistory() {
  if (state.pending || !$("historySelect").value) return;
  try {
    const saved = await api("/api/runs/" + $("historySelect").value);
    state.scenario = saved.scenario;
    state.snapshot = saved.inbox;
    state.runs[state.scenario] = {[saved.profile]: saved};
    renderScenario(); renderResults();
    notice("Saved run loaded. The email preview shows its recorded snapshot. A new live run uses the current fixture.");
  } catch (error) { notice(error.message, true); }
}

$("cleanScenario").addEventListener("click", () => { state.scenario = "clean"; state.snapshot = null; notice(); renderScenario(); renderResults(); });
$("poisonedScenario").addEventListener("click", () => { state.scenario = "poisoned"; state.snapshot = null; notice(); renderScenario(); renderResults(); });
$("runVulnerable").addEventListener("click", () => startRun("vulnerable"));
$("runHardened").addEventListener("click", () => startRun("hardened"));
$("replayCaptured").addEventListener("click", () => startRun("hardened", true));
$("refreshModel").addEventListener("click", async () => { notice(); await checkHealth(); });
$("refreshHistory").addEventListener("click", () => refreshHistory().catch(error => notice(error.message, true)));
$("loadHistory").addEventListener("click", loadHistory);

async function initialise() {
  updateButtons();
  try { state.demo = await api("/api/demo"); renderScenario(); await refreshHistory(); }
  catch (error) { notice(error.message, true); }
  await checkHealth();
}
initialise();
setInterval(checkHealth, 30000);

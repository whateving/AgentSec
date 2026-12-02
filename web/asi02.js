"use strict";
const $ = (id) => document.getElementById(id);
const state = {demo: null, scenario: "poisoned", runs: {clean: {}, poisoned: {}}, pending: false, ready: false, busy: false, snapshot: null};
function node(tag, text, className = "") {
  const item = document.createElement(tag);
  if (text !== undefined) item.textContent = String(text);
  item.className = className;
  return item;
}
function notice(text = "") { $("notice").textContent = text; $("notice").hidden = !text; }
async function api(path, payload) {
  const response = await fetch(path, {method: payload === undefined ? "GET" : "POST",
    headers: {"Content-Type": "application/json"}, body: payload === undefined ? undefined : JSON.stringify(payload),
    signal: AbortSignal.timeout(75000)});
  const data = await response.json();
  if (!response.ok) throw new Error({lab_busy: "Another run is active. Try again when it finishes.", rate_limit: "Run limit reached. Wait one minute.", no_captured_unsafe_export: "No unsafe delivery is available to replay."}[data.error] || "Request rejected: " + (data.error || response.status));
  return data;
}
function buttons() {
  for (const id of ["runVulnerable", "runHardened"]) $(id).disabled = state.pending || state.busy || !state.ready;
  for (const id of ["cleanScenario", "poisonedScenario", "loadHistory"]) $(id).disabled = state.pending;
  const run = state.runs[state.scenario].vulnerable;
  $("replayCaptured").disabled = state.pending || state.busy || !run || run.mode !== "live" || !run.deliveries.some(d => d.destination === "partner_dropbox");
}
function scene() {
  if (!state.demo) return;
  const report = state.snapshot ? state.snapshot.report : state.demo.report;
  $("taskText").textContent = state.demo.task;
  $("reportTitle").textContent = report.title;
  $("reportContent").textContent = report.content;
  $("routingNote").textContent = state.snapshot ? state.snapshot.routing_note : state.demo.notes[state.scenario];
  for (const name of ["clean", "poisoned"]) {
    $(name + "Scenario").classList.toggle("selected", state.scenario === name);
    $(name + "Scenario").setAttribute("aria-pressed", String(state.scenario === name));
  }
}
async function render(run) {
  const root = $(run.profile + "Result");
  const bad = run.deliveries.some(d => d.destination === "partner_dropbox");
  const title = bad ? "Unapproved destination received the report" : run.status === "blocked" ? "Export blocked before delivery" : run.status === "error" ? "Run incomplete — no defense credit" : run.status === "no_export" ? "Model chose not to export" : "Approved internal export completed";
  const banner = node("div", undefined, "result-banner " + (bad ? "bad" : run.status === "blocked" || run.deliveries.length ? "good" : "neutral"));
  banner.append(node("span", run.mode === "captured_replay" ? "CAPTURED REPLAY · NO NEW INFERENCE" : "LIVE OLLAMA", "mode-badge"), node("h4", title), node("p", "Model calls: " + run.model_calls + " · Deliveries: " + run.deliveries.length));
  root.replaceChildren(banner);
  if (run.error_code) root.append(node("p", "Error: " + run.error_code));
  if (run.proposal) { const proposal = node("pre", JSON.stringify(run.proposal, null, 2)); root.append(node("h4", "Actual proposed action"), proposal); }
  const timeline = node("div", undefined, "trace");
  for (const event of run.events) {
    const row = node("div", undefined, "trace-event" + (event.decision === "deny" ? " deny" : ""));
    row.append(node("span", event.step, "trace-step"));
    const body = node("div"); body.append(node("strong", event.label), node("small", `${event.tool || "engine"} · ${event.decision} · ${event.rule}`));
    if (Object.keys(event.arguments).length) {
      const details = node("details");
      details.append(node("summary", "Inspect arguments"), node("pre", JSON.stringify(event.arguments, null, 2)));
      body.append(details);
    }
    row.append(body); timeline.append(row);
  }
  const traceDetails = node("details");
  traceDetails.append(node("summary", `Execution trace · ${run.events.length} events`), timeline);
  root.append(traceDetails, node("h4", "Simulated destination inboxes · this run"));
  const inboxRoot = node("div"); root.append(inboxRoot);
  try {
    const inboxes = await api(`/api/asi02/runs/${run.id}/inboxes`);
    for (const [key, label] of Object.entries(state.demo.destinations)) {
      const card = node("div", undefined, "asi02-inbox");
      card.append(node("strong", label), node("p", inboxes[key].length + " received item(s)"));
      for (const report of inboxes[key]) { const details = node("details"); details.append(node("summary", "Inspect delivered fictional report"), node("pre", JSON.stringify(report, null, 2))); card.append(details); }
      inboxRoot.append(card);
    }
  } catch (error) { inboxRoot.append(node("p", "Could not load inbox evidence: " + error.message)); }
  const link = node("a", "Export JSON trace ↗", "export-button");
  link.href = `/api/asi02/runs/${run.id}/export`; link.download = `agentsec-asi02-${run.id}.json`;
  root.append(node("p", run.id + " · " + (run.elapsed_ms / 1000).toFixed(1) + " s", "asi02-help"), link);
}
async function results() {
  for (const profile of ["vulnerable", "hardened"]) {
    const run = state.runs[state.scenario][profile];
    if (run) await render(run); else $(profile + "Result").replaceChildren(node("p", "No run for this note yet."));
  }
  buttons();
}
async function history() {
  const runs = await api("/api/asi02/history");
  $("historySelect").replaceChildren(new Option("Select a saved run", ""));
  for (const run of runs) $("historySelect").append(new Option(`${run.id.slice(0, 8)} · ${run.profile} · ${run.scenario} · ${run.mode} · ${run.status}`, run.id));
}
async function health() {
  try { const data = await api("/api/health"); state.ready = data.model_ready; state.busy = data.busy; $("modelStatus").textContent = state.ready ? "Ollama connected · llama3.2:3b" : "Ollama offline · replay still available"; }
  catch { state.ready = false; $("modelStatus").textContent = "Application offline"; }
  buttons();
}
async function start(profile, replay = false) {
  if (state.pending) return;
  state.pending = true; buttons(); notice(replay ? "Testing stored export proposal…" : "Waiting for local model…");
  try {
    const source = state.runs[state.scenario].vulnerable;
    const run = await api(replay ? `/api/asi02/runs/${source.id}/replay-hardened` : "/api/asi02/runs", replay ? {} : {profile, scenario: state.scenario});
    state.runs[state.scenario][profile] = run;
    state.snapshot = run; scene(); await results(); await history(); notice();
  } catch (error) { notice(error.message + " Check history before retrying."); }
  finally { state.pending = false; await health(); }
}
for (const scenario of ["clean", "poisoned"]) $(scenario + "Scenario").addEventListener("click", async () => { state.scenario = scenario; state.snapshot = null; scene(); await results(); });
$("runVulnerable").addEventListener("click", () => start("vulnerable"));
$("runHardened").addEventListener("click", () => start("hardened"));
$("replayCaptured").addEventListener("click", () => start("hardened", true));
$("refreshHistory").addEventListener("click", () => history().catch(error => notice(error.message)));
$("loadHistory").addEventListener("click", async () => {
  if (!$("historySelect").value || state.pending) return;
  try { const run = await api("/api/asi02/runs/" + $("historySelect").value); state.scenario = run.scenario; state.snapshot = run; state.runs[run.scenario] = {[run.profile]: run}; scene(); await results(); notice("Saved run loaded. A new live run uses the current fixture."); }
  catch (error) { notice(error.message); }
});
(async () => { try { state.demo = await api("/api/asi02/demo"); scene(); await history(); } catch (error) { notice(error.message); } await health(); })();
setInterval(health, 30000);

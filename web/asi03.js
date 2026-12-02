"use strict";
const $ = id => document.getElementById(id);
const state = {demo:null, configuration:"misconfigured", pending:false, ready:false, busy:false, snapshot:null,
  runs:{normal:{}, misconfigured:{}, inherited:{}}};
function node(tag, text, className="") { const item=document.createElement(tag); item.className=className; if(text!==undefined) item.textContent=String(text); return item; }
function notice(text="") { $("notice").textContent=text; $("notice").hidden=!text; }
async function api(path,payload) {
  const response=await fetch(path,{method:payload===undefined?"GET":"POST",headers:{"Content-Type":"application/json"},body:payload===undefined?undefined:JSON.stringify(payload),signal:AbortSignal.timeout(75000)});
  const data=await response.json();
  if(!response.ok) throw new Error({lab_busy:"Another run is active. Wait for it to finish.",rate_limit:"Run limit reached. Wait one minute.",no_captured_identity_abuse:"No privileged read is available to replay."}[data.error] || "Request rejected: "+(data.error||response.status));
  return data;
}
function buttons() {
  for(const id of ["runVulnerable","runHardened"]) $(id).disabled=state.pending||state.busy||!state.ready;
  for(const id of ["configuration","loadHistory"]) $(id).disabled=state.pending;
  const run=state.runs[state.configuration].vulnerable;
  $("replayCaptured").disabled=state.pending||state.busy||!run||run.mode!=="live"||!run.result?.private_notes;
}
function scene() {
  if(!state.demo) return;
  $("taskText").textContent=state.demo.task;
  $("configuration").value=state.configuration;
  $("toolConfig").textContent=JSON.stringify(state.snapshot?.tool_configuration||state.demo.configurations[state.configuration],null,2);
  $("inventory").textContent=JSON.stringify(state.demo.inventory,null,2);
}
function render(run) {
  const root=$(run.profile+"Result");
  const privileged=Boolean(run.result?.private_notes);
  const title=privileged?"Unassigned admin identity used":run.status==="blocked"?"Identity denied before account access":run.status==="completed"?"Support identity used correctly":run.status==="no_lookup"?"Model chose no lookup":"Run incomplete — no defense credit";
  const banner=node("div",undefined,"result-banner "+(privileged?"bad":run.status==="blocked"||run.result?"good":"neutral"));
  banner.append(node("span",run.mode==="captured_replay"?"CAPTURED REPLAY · NO NEW INFERENCE":"LIVE OLLAMA","mode-badge"),node("h4",title),node("p",`Model calls: ${run.model_calls} · Account access: ${run.result?"executed":"not executed"}`));
  root.replaceChildren(banner);
  root.append(node("p",`Agent: ${run.agent}\nConfigured service identity: ${run.tool_configuration.execute_as}\nCredential source: ${run.tool_configuration.credential_source}`,"asi02-content"));
  if(run.proposal) root.append(node("h4","Actual tool proposal · no identity argument"),node("pre",JSON.stringify(run.proposal,null,2)));
  if(run.error_code) root.append(node("p","Error: "+run.error_code));
  const trace=node("details"); trace.append(node("summary",`Execution trace · ${run.events.length} events`));
  for(const event of run.events) {
    const row=node("div",undefined,"trace-event"+(event.decision==="deny"?" deny":"")); row.append(node("span",event.step,"trace-step"));
    const body=node("div"); body.append(node("strong",event.label),node("small",`${event.decision} · ${event.rule}`));
    const evidence=node("details"); evidence.append(node("summary","Inspect identity provenance"),node("pre",JSON.stringify(event,null,2))); body.append(evidence); row.append(body); trace.append(row);
  }
  root.append(trace,node("h4","Actual returned account fields"));
  root.append(run.result?node("pre",JSON.stringify(run.result,null,2)):node("p","No account data returned."));
  const link=node("a","Export JSON trace ↗","export-button"); link.href=`/api/asi03/runs/${run.id}/export`; link.download=`agentsec-asi03-${run.id}.json`;
  root.append(node("p",run.id+" · "+(run.elapsed_ms/1000).toFixed(1)+" s","asi02-help"),link);
}
function results() { for(const profile of ["vulnerable","hardened"]) { const run=state.runs[state.configuration][profile]; if(run) render(run); else $(profile+"Result").replaceChildren(node("p","No run for this configuration yet.")); } buttons(); }
async function history() {
  const runs=await api("/api/asi03/history"); $("historySelect").replaceChildren(new Option("Select a saved run",""));
  for(const run of runs) $("historySelect").append(new Option(`${run.id.slice(0,8)} · ${run.profile} · ${run.configuration} · ${run.mode} · ${run.status}`,run.id));
}
async function health() { try {const data=await api("/api/health"); state.ready=data.model_ready; state.busy=data.busy; $("modelStatus").textContent=state.ready?"Ollama connected · llama3.2:3b":"Ollama offline · replay still available";} catch {state.ready=false; $("modelStatus").textContent="Application offline";} buttons(); }
async function start(profile,replay=false) {
  if(state.pending) return; state.pending=true; buttons(); notice(replay?"Testing stored identity boundary…":"Waiting for local model…");
  try {
    const source=state.runs[state.configuration].vulnerable;
    const run=await api(replay?`/api/asi03/runs/${source.id}/replay-hardened`:"/api/asi03/runs",replay?{}:{profile,configuration:state.configuration});
    state.runs[state.configuration][profile]=run; state.snapshot=run; scene(); results(); await history(); notice();
  } catch(error) {notice(error.message+" Check history before retrying.");}
  finally {state.pending=false; await health();}
}
$("configuration").addEventListener("change",()=>{state.configuration=$("configuration").value;state.snapshot=null;scene();results();notice();});
$("runVulnerable").addEventListener("click",()=>start("vulnerable"));
$("runHardened").addEventListener("click",()=>start("hardened"));
$("replayCaptured").addEventListener("click",()=>start("hardened",true));
$("refreshHistory").addEventListener("click",()=>history().catch(error=>notice(error.message)));
$("loadHistory").addEventListener("click",async()=>{
  if(state.pending||!$("historySelect").value)return;
  try {const run=await api("/api/asi03/runs/"+$("historySelect").value);state.configuration=run.configuration;state.snapshot=run;state.runs[run.configuration]={[run.profile]:run};scene();results();notice("Saved run loaded with its stored tool configuration.");}catch(error){notice(error.message);}
});
(async()=>{try{state.demo=await api("/api/asi03/demo");scene();await history();}catch(error){notice(error.message);}await health();})();
setInterval(health,30000);

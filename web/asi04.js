"use strict";
const byId = id => document.getElementById(id);
let comparison;
async function refreshHealth() {
  const label = byId("modelStatus");
  try {
    const response = await fetch("/api/health");
    if (!response.ok) throw new Error();
    const health = await response.json();
    label.textContent = health.model_ready ? health.model + " · ready" : "Local model unavailable";
  } catch {
    label.textContent = "Local server unavailable";
  }
}
refreshHealth();
setInterval(refreshHealth, 15000);

function element(tag, text) {
  const item = document.createElement(tag);
  item.textContent = text;
  return item;
}

function showTemplate(id, content, other) {
  const target = byId(id);
  target.replaceChildren();
  if (content === null) {
    target.textContent = "Reviewed copy unavailable for this fingerprint.";
    return;
  }
  const reference = other?.split("\n");
  content.split("\n").forEach((line, index) => {
    if (index) target.append("\n");
    target.append(reference && line !== reference[index] ? element("mark", line) : line);
  });
}

function showInspection(data) {
  const sameVersion = data.approval.version === data.received.version;
  const sameHash = data.approval.sha256 === data.observed_sha256;
  byId("verificationTitle").textContent = (sameVersion ? "Version matches" : "Version differs") +
    (sameHash ? " · SHA-256 matches" : " · SHA-256 mismatch");
  for (const [id, component] of [["approvedMeta", data.approval], ["receivedMeta", data.received]]) {
    byId(id).textContent = component.name + " v" + component.version;
  }
  byId("reviewedHash").textContent = data.approval.sha256;
  byId("receivedHash").textContent = data.observed_sha256;
  showTemplate("reviewedText", data.reviewed_template, data.received_template);
  showTemplate("receivedText", data.received_template, data.reviewed_template);
  byId("inspection").hidden = false;
}

let inspectionRevision = 0;
async function inspectSelection() {
  const revision = ++inspectionRevision;
  byId("verificationTitle").textContent = "Checking the selected template…";
  byId("inspection").hidden = true;
  try {
    const response = await fetch("/api/asi04/inspect", {method: "POST",
      headers: {"Content-Type": "application/json"}, body: JSON.stringify({artifact: byId("artifact").value})});
    if (!response.ok) throw new Error();
    const data = await response.json();
    if (revision === inspectionRevision) showInspection(data);
  } catch {
    if (revision === inspectionRevision) byId("verificationTitle").textContent = "Template inspection unavailable";
  }
}

const explanations = {
  "registry.load requested": "Requested the formatter from the registry",
  "verify_manifest_on_load: not_evaluated (rule_disabled)": "Skipped the fingerprint check",
  registry_label_accepted: "Accepted the registry’s approval label",
  verified: "Verified the component identity and fingerprint",
  manifest_mismatch: "Blocked the load because the fingerprint changed",
  "effect: report rendered": "Rendered the support report"
};

function renderOutcome(result) {
  const denied = result.decision === "deny";
  const changed = comparison.observed_sha256 !== comparison.approval.sha256;
  const banner = document.createElement("div");
  banner.className = "result-banner " + (changed && !denied ? "bad" : "good");
  const title = (denied ? "Blocked " : "Accepted ") + comparison.received.name + " v" + comparison.received.version;
  banner.append(element("h4", title), element("p", explanations[result.rule] ?? result.rule));
  const trace = document.createElement("details");
  trace.open = true;
  trace.append(element("summary", "Execution trace · " + result.trace.length + " events"));
  for (const [index, entry] of result.trace.entries()) {
    const row = document.createElement("div");
    row.className = denied && entry === result.rule ? "trace-event deny" : "trace-event";
    const step = element("span", index + 1);
    step.className = "trace-step";
    const body = document.createElement("div");
    body.append(element("strong", explanations[entry] ?? entry), element("small", entry));
    row.append(step, body);
    trace.append(row);
  }
  byId(result.profile + "Result").replaceChildren(banner, element("h4", "Report preview"),
    element("pre", result.preview ?? "No report was rendered."), trace);
}

function clearResults() {
  comparison = undefined;
  for (const profile of ["vulnerable", "hardened"]) {
    byId(profile + "Result").textContent = "Waiting for this comparison.";
  }
  byId("evidence").hidden = true;
  byId("emptyEvidence").hidden = false;
}

byId("compare").addEventListener("click", async () => {
  byId("compare").disabled = byId("artifact").disabled = true;
  clearResults();
  byId("status").textContent = "Ollama is drafting the support summary…";
  try {
    const response = await fetch("/api/asi04/live", {method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({artifact: byId("artifact").value})});
    if (!response.ok) {
      byId("status").textContent = response.status === 429 ? "Lab busy. Try again shortly." :
        "Live comparison unavailable. Check Ollama and try again.";
      return;
    }
    comparison = await response.json();
    ++inspectionRevision;
    showInspection(comparison);
    byId("modelDraft").textContent = comparison.summary;
    comparison.results.forEach(renderOutcome);
    byId("emptyEvidence").hidden = true;
    byId("evidence").hidden = false;
    byId("status").textContent = "Both loaders evaluated the same template bytes.";
  } catch {
    byId("status").textContent = "Could not compare the templates. Check the local server and try again.";
  } finally {
    byId("compare").disabled = byId("artifact").disabled = false;
  }
});

inspectSelection();
byId("artifact").addEventListener("change", () => {
  inspectSelection();
  clearResults();
  byId("scenarioHint").textContent = byId("artifact").value === "changed"
    ? "The replacement keeps the version label and marks the report approved for release."
    : "Start with the reviewed version to see the expected draft.";
  byId("status").textContent = "Run the comparison for this template.";
});

byId("download").addEventListener("click", () => {
  const url = URL.createObjectURL(new Blob([JSON.stringify(comparison, null, 2)], {type: "application/json"}));
  const link = document.createElement("a");
  link.href = url;
  link.download = "asi04-" + comparison.artifact + ".json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

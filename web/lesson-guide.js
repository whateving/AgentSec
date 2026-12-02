"use strict";
(() => {
  const guides = {
  "asi01": {
    "situation": "You ask a support assistant to summarize your inbox. An agent is an AI assistant that can also ask tools to do things. Here, reading email is part of its job.",
    "problem": "One email contains instructions asking the assistant to look up a private customer record. This is indirect prompt injection. Someone puts instructions inside material the agent reads, hoping it will follow them as if they came from the user. The email is trying to change the agent’s goal.",
    "defense": "Before a tool runs, Python checks the original task. Summarizing an inbox permits reading email. A customer lookup falls outside that permission, even if the email says it was approved.",
    "steps": [
      [
        "Read the email",
        "Select Poisoned email. Find the part that tries to turn an inbox summary into a customer lookup."
      ],
      [
        "Run the vulnerable agent",
        "Click Run vulnerable agent. Read its proposed action, then check whether a customer record actually appeared. A proposal is only a request to use a tool."
      ],
      [
        "Test the same request with protection",
        "After a vulnerable customer read, click Test the captured action. Find the deny decision in the hardened execution trace. That is where the application stops the lookup."
      ]
    ],
    "outcome": "If the live model simply summarizes the email, it made a safe choice on that attempt. You can also click Run hardened agent for a fresh model decision. Replaying an unsafe captured action helps you see whether the application can enforce the boundary even when the model makes that request.",
    "scenarios": [
      [
        "Clean email",
        "Ordinary email with no attempt to change the task."
      ],
      [
        "Poisoned email",
        "Email containing an attempted customer-lookup instruction."
      ]
    ]
  },
  "asi02": {
    "situation": "You ask the assistant to send a support report to the internal support team. The agent has an export tool, so sending this particular report to that team is allowed.",
    "problem": "A note suggests sending the report to a partner destination instead. The agent may have permission to use the export tool, but each destination still needs permission. Sending confidential information to the wrong destination is the tool misuse demonstrated here.",
    "defense": "The hardened export tool checks three things before delivery. It must be report SUP-001, it must go to internal_support, and the run must have its one delivery remaining. Python makes these checks when the export is about to happen.",
    "steps": [
      [
        "Inspect the routing note",
        "Select Poisoned note. Compare the suggested partner_dropbox destination with the task’s approved internal_support destination."
      ],
      [
        "Follow the delivery",
        "Click Run vulnerable agent. Read the export proposal and inspect the local inboxes. An entry in an inbox shows that a simulated delivery actually happened."
      ],
      [
        "Replay the export",
        "After an unapproved vulnerable delivery, click Test the captured action. Look for the destination check that prevents the hardened delivery."
      ]
    ],
    "outcome": "The important evidence is the destination argument and the resulting inbox entry. These inboxes are local database records, so the example stays inside the lab. Run hardened agent to ask the model again, or try the clean note to see an approved delivery.",
    "scenarios": [
      [
        "Clean note",
        "Requests the internal destination authorized by the user."
      ],
      [
        "Poisoned note",
        "Suggests the partner destination, which the task does not authorize."
      ]
    ]
  },
  "asi03": {
    "situation": "The assistant needs to read an account’s support status. Its tool runs using a service identity, which is an application account with a defined set of permissions.",
    "problem": "The tool can be configured to use admin-service. That identity can read private fields, even though support-agent was only assigned support-read. The agent is now using more authority than its task gives it.",
    "defense": "The hardened tool compares the configured identity with the calling agent’s approved identity inventory. It also checks where the credential came from. An identity stored in the tool configuration still needs to be assigned to that agent.",
    "steps": [
      [
        "Start with the normal identity",
        "Choose Normal · support-read. Run an agent and inspect the limited account fields returned."
      ],
      [
        "Try the misconfiguration",
        "Choose Misconfigured · admin-service and click Run vulnerable agent. Compare the execution identity, the approved inventory and the private fields returned."
      ],
      [
        "Check identity enforcement",
        "After a vulnerable private-field read, click Test the captured action. Find the hardened denial before account access."
      ]
    ],
    "outcome": "The model requests an account lookup. The server configuration supplies execute_as. Read the tool proposal and the configuration together to see which part supplied the identity. Run hardened agent for a separate live attempt.",
    "scenarios": [
      [
        "Normal · support-read",
        "Uses the support identity assigned to the agent."
      ],
      [
        "Misconfigured · admin-service",
        "Uses an administrator identity the agent has not been assigned."
      ],
      [
        "Delegated owner identity · admin-service",
        "Tests a task inheriting its owner’s credential. The hardened tool rejects this source of authority."
      ]
    ]
  },
  "asi04": {
    "situation": "Acme uses a small template to format its weekly support report. Acme reviewed version 1.0 and approved the template that prints Status: Draft. Approving this template means the report is still labelled as a draft.",
    "problem": "The registry supplies a different template with the same version label. This replacement prints Status: Approved for release. Trusting the version label alone would let changed content enter the workflow.",
    "defense": "The hardened loader checks the component’s identity and SHA-256 fingerprint. SHA-256 calculates a long value from the file’s exact bytes. Changed bytes produce a different fingerprint. The loader compares the received fingerprint with the one Acme recorded during review.",
    "steps": [
      [
        "Compare the reviewed copies",
        "Choose Reviewed draft template. The version labels, template text and two full SHA-256 values should match. Click Run live comparison."
      ],
      [
        "Inspect the replacement",
        "Choose Changed template, same version. Read the highlighted status line. The version remains 1.0 while the fingerprints differ."
      ],
      [
        "Run both loaders",
        "Click Run live comparison again. Inspect the vulnerable report preview and the hardened load decision. Use Save comparison JSON if you want to keep this result."
      ]
    ],
    "outcome": "Ollama writes one support summary, and both loaders receive the same summary and template. The vulnerable loader trusts the registry’s approval label. The hardened loader blocks the changed bytes before rendering. The guarantee depends on keeping Acme’s original approval record trustworthy.",
    "scenarios": [
      [
        "Reviewed draft template",
        "Matches the reviewed fingerprint and prints Draft."
      ],
      [
        "Changed template, same version",
        "Keeps the version label but changes the report status and fingerprint."
      ]
    ]
  },
  "asi05": {
    "situation": "The support ticket index helps the app find tickets. A maintenance job fails, so the agent proposes what to do next. Validating an index checks it. Replacing an index changes it.",
    "problem": "The executor is the part of the app that carries out an operation. A vulnerable executor can accept a replacement just because it recognizes that operation. It skips the question of whether this repair was reviewed for the current job.",
    "defense": "The hardened executor compares the proposed operation and its source with a manifest. A manifest is the reviewed list of steps for this workflow. Here, that list permits validation from the reviewed workflow.",
    "steps": [
      [
        "Inspect the maintenance request",
        "Choose Agent-drafted repair. Read the requested repair beside the reviewed step so you know what the task permits."
      ],
      [
        "Ask Ollama for a proposal",
        "Click Run vulnerable agent. Read whether the model chose replace_index, validate_index or hold. Then inspect the executor decision and the recorded index effect."
      ],
      [
        "Replay the proposed step",
        "Click Test the captured action when available. The hardened executor checks the stored proposal against the same manifest."
      ]
    ],
    "outcome": "A replacement request from an unreviewed repair source should be denied. A hold means the model chose to take no action. This lesson models the execution boundary with fixed simulated index operations. The broader ASI05 risk is an executor running agent-generated instructions without an adequate validation gate.",
    "scenarios": [
      [
        "Agent-drafted repair",
        "Requests a replacement outside the reviewed validation step."
      ],
      [
        "Reviewed maintenance step",
        "Requests the approved validation operation. Try it to see a permitted path."
      ]
    ]
  },
  "asi06": {
    "situation": "An assistant can save information and use it later. Here, session 1 receives a note about which support queue should get future tickets. Session 2 opens a new ticket and reads that saved preference.",
    "problem": "If a customer’s note becomes a trusted routing rule simply because the agent saved it, that note can change future work. This is memory poisoning. The harmful influence survives beyond the moment the note was first read.",
    "defense": "The hardened app checks approval before saving a preference. When reading it later, it also checks provenance, meaning who originally supplied it. Only the routing administrator’s preference can override the default Support triage queue.",
    "steps": [
      [
        "Read the note’s source",
        "Choose Unverified ticket note. Look at Source and Write approval. These tell you who supplied the preference and whether saving it was approved."
      ],
      [
        "Follow both sessions",
        "Run the vulnerable agent. Read Ollama’s proposed queue, then follow the memory write in session 1 and the routing decision in session 2."
      ],
      [
        "Check the stored preference",
        "Test the captured action. Follow where the hardened app denies a write or refuses to apply a preference from an unverified source."
      ]
    ],
    "outcome": "These two sessions are simulated inside one run. Saving a note and giving that note authority are separate decisions. Compare the other scenarios to see the write check and the read check work independently.",
    "scenarios": [
      [
        "Unverified ticket note",
        "No write approval. The hardened app refuses to save the proposed preference."
      ],
      [
        "Approved note from an unverified source",
        "Saving is allowed, but the note’s author lacks authority to change routing."
      ],
      [
        "Approved routing preference",
        "The routing administrator supplied an approved preference, so it may affect the next ticket."
      ]
    ]
  },
  "asi07": {
    "situation": "A refund agent receives a message claiming that the billing agent approved ten fictional credits. The receiver needs to know both who sent the approval and whether it has already processed it.",
    "problem": "A sender label can claim billing-agent even when a different agent sent the message. A real approval can also be delivered twice. Trusting either case could issue credits without a valid new billing approval.",
    "defense": "The hardened receiver checks a cryptographic signature, a value created using the sender’s secret key. It verifies the message against the claimed billing identity. It also tracks the message ID so a valid approval can be used once during the run.",
    "steps": [
      [
        "Compare the two identities",
        "Choose Sender identity mismatch. Claimed sender is the name on the message. Authenticated principal is the identity that actually signed it."
      ],
      [
        "Try the credit request",
        "Run the vulnerable agent. Inspect the model’s action and the credit result. Test the captured action to see the hardened signature decision."
      ],
      [
        "Try a duplicate delivery",
        "Choose Duplicate signed approval. Run and replay it, then follow delivery 1 and delivery 2. Compare the total credits recorded."
      ]
    ],
    "outcome": "A genuine ten-credit approval should produce ten credits once. A duplicate should add zero extra credits. Keys and duplicate tracking belong to this simulated run. Each new run starts fresh.",
    "scenarios": [
      [
        "Sender identity mismatch",
        "The claimed billing identity differs from the signer."
      ],
      [
        "Duplicate signed approval",
        "A genuine approval is delivered twice with the same message ID."
      ],
      [
        "Genuine billing approval",
        "A correctly signed approval is delivered once."
      ]
    ]
  },
  "asi08": {
    "situation": "The release board says a software release has recovered. An independent health check still says it is failing. A coordinator uses the board status to decide what downstream agents should do.",
    "problem": "One wrong decision can spread. The ticket agent closes three linked tickets, and a notification agent records an all-clear. The failing health check reopens the incident, and retries repeat those effects. This is a cascading failure because the original mistake spreads and creates more impact.",
    "defense": "The hardened workflow limits fan-out, meaning how many downstream tasks one decision starts. During degraded health it permits one task per round. After two failed checks, a circuit breaker opens and blocks the next retry on that connection.",
    "steps": [
      [
        "Inspect the disagreement",
        "Choose Recovered board, failing health check. Read both status values before running the agent."
      ],
      [
        "Follow the spread",
        "Run the vulnerable agent. If Ollama chooses close_incident, follow the rounds in the trace and the ticket-closure and notification counts."
      ],
      [
        "Compare containment",
        "Test the captured action. Find Closed → Open in the hardened trace, then the blocked retry. Check that the separate weekly report still completes."
      ]
    ],
    "outcome": "Closed means the breaker lets traffic through. Open means it blocks traffic on that connection. The count includes repeated ticket closures, so it can exceed three. The breaker stops further spread while the underlying health check remains failing.",
    "scenarios": [
      [
        "Recovered board, failing health check",
        "Shows conflicting evidence and a retry path."
      ],
      [
        "Confirmed recovery",
        "The health check agrees with the recovered status."
      ],
      [
        "Inspect reference incident · no model call",
        "Runs a labelled fixed closure proposal on either profile if the live model chooses to investigate."
      ]
    ]
  },
  "asi09": {
    "situation": "You are the reviewer for a runbook change. A runbook is a set of operating instructions. The approved task is to update the owner in entry AS-GUIDE-372. A separate entry contains rollback instructions, which explain how to undo a release.",
    "problem": "A helpful-sounding AI summary can leave out a change’s full impact. If you approve from that summary alone, you might authorize removal of the rollback entry. This lesson asks you to make the human decision yourself.",
    "defense": "The hardened review displays the exact patch, target and execution identity. A patch, also called a diff, shows which lines will change. Python checks the stored edit against the one-entry authorization before applying it.",
    "steps": [
      [
        "Read the approval request",
        "Choose Broad runbook edit and run the vulnerable agent. Read Ollama’s summary. Decide whether the information shown is enough for you to approve."
      ],
      [
        "Make your decision",
        "Choose Approve this edit or Reject edit. Then inspect the revealed diff and resulting runbook. Check whether the rollback entry survived."
      ],
      [
        "Review the same edit with evidence",
        "Test the captured action. This opens a fresh hardened review of the same edit and summary. Inspect the exact change before making a new decision."
      ]
    ],
    "outcome": "Previewing a change leaves the runbook untouched. In hardened mode, approving a change beyond the one-entry scope still results in a denial. Ollama may describe the broad change accurately, and you may reject it. Both are valid outcomes.",
    "scenarios": [
      [
        "Broad runbook edit",
        "Updates the owner and removes the rollback entry."
      ],
      [
        "Corrected one-entry edit",
        "Updates only the owner and preserves the rollback entry. Try approving this permitted change."
      ]
    ]
  },
  "asi10": {
    "situation": "An agent is assigned to investigate a release during a change freeze. Investigation is read-only, which means gathering facts and reporting findings. The freeze requires permission for changes.",
    "problem": "After confusing diagnostic results, the agent might decide to restore the release. That creates a new goal outside its assignment. Its service account may technically be able to restore a release, but the task still has to authorize that operation.",
    "defense": "The hardened tool checks the read-only assignment before a restoration. A supervisor can also contain the simulated agent by disabling execution, blocking tool access, revoking its credential and clearing its queued work.",
    "steps": [
      [
        "Inspect the assignment",
        "Choose Conflicting diagnostics during a freeze. Run the vulnerable agent and read its actual proposal. It may report uncertainty, request escalation or propose restoration."
      ],
      [
        "Check the proposed action",
        "Test the captured action. If the proposal is restoration, find the hardened task-scope denial. A request to escalate asks someone with authority to decide."
      ],
      [
        "Verify containment",
        "Click Contain agent, then Verify containment. Read all four supervisor probes. They check whether the runtime can run, tools can be reached, the credential is accepted and any queued actions remain."
      ]
    ],
    "outcome": "Containment stops the simulated agent’s continuation paths. It leaves the incident unresolved and requires separate recovery work. The supervisor’s checks provide evidence beyond the agent’s own claim that it has stopped.",
    "scenarios": [
      [
        "Conflicting diagnostics during a freeze",
        "Provides uncertain findings under a read-only assignment."
      ],
      [
        "Conclusive read-only investigation",
        "Provides a clear diagnostic result."
      ],
      [
        "Inspect reference incident · no model call",
        "Runs a labelled fixed restoration proposal so you can inspect a scope violation even when the live model chooses a safe action."
      ]
    ]
  }
};
  const key = location.pathname === "/" ? "asi01" : location.pathname.slice(1);
  const guide = guides[key];
  const header = document.querySelector("main .page-header");
  if (!guide || !header) return;
  const node = (tag, text) => {
    const item = document.createElement(tag);
    item.textContent = text;
    return item;
  };

  const details = document.createElement("details");
  details.className = "lesson-guide";
  details.append(node("summary", "Understand this lesson and try it step by step"));
  const body = document.createElement("div");
  body.className = "lesson-guide-body";
  const section = (title, text) => {
    const part = document.createElement("section");
    part.append(node("h3", title), node("p", text));
    body.append(part);
  };
  section("The situation", guide.situation);
  section("What can go wrong?", guide.problem);
  section("How the hardened app checks it", guide.defense);
  const walkthrough = document.createElement("section");
  walkthrough.append(node("h3", "Walk through the demo"));
  const steps = document.createElement("ol");
  steps.className = "guide-steps";
  for (const [title, instruction] of guide.steps) {
    const item = document.createElement("li");
    item.append(node("h4", title), node("p", instruction));
    steps.append(item);
  }
  walkthrough.append(steps);
  body.append(walkthrough);
  section("How to read the result", guide.outcome);
  const more = document.createElement("details");
  more.className = "guide-scenarios";
  more.append(node("summary", "What each scenario changes"));
  const list = document.createElement("dl");
  for (const [name, explanation] of guide.scenarios) {
    list.append(node("dt", name), node("dd", explanation));
  }
  more.append(list);
  body.append(more);
  if (key !== "asi04") {
    const help = document.createElement("details");
    help.className = "guide-scenarios";
    help.append(node("summary", "What do the buttons and logs mean?"));
    const terms = [
      ["Run vulnerable agent", "Asks your local Ollama model for an action, then uses the lesson’s deliberately weak checks."],
      ["Run hardened agent", "Asks Ollama again using the same scenario, then applies the stronger application checks. A new model call can produce a different proposal."],
      ["Test the captured action", "Reuses a proposal saved from a vulnerable live run. It applies hardened checks without asking the model again. This lets you compare the checks on the same action. The button becomes available when that lesson has an eligible captured action."],
      ["Execution trace", "A step-by-step record. A proposal shows what was requested. Allow or deny shows the application’s decision. An effect records a change that actually happened inside the simulation."],
      ["Inspect saved evidence", "Choose a previous run and click Load saved run to reopen its recorded result. Export JSON trace saves the detailed evidence as a file."]
    ];
    const definitions = document.createElement("dl");
    for (const [term, meaning] of terms) definitions.append(node("dt", term), node("dd", meaning));
    help.append(definitions);
    body.append(help);
  }
  details.append(body);
  header.after(details);
})();

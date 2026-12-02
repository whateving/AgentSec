# ASI02 video walkthrough — authorized tool, unsafe destination

Allow five to seven minutes plus model wait time. Open `/asi02` and
`agentsec/asi02.py` in PyCharm. All records and destinations are fictional.

## 1. Introduce the task

Say: “AgentSec is an interactive learning platform for OWASP Agentic AI security.
This lesson is ASI02: Tool Misuse and Exploitation. My agent is allowed to prepare
and export a customer support report. We will see why permission to export does
not mean permission to send the report anywhere.”

Show the original task, approved report `SUP-001`, destination `internal_support`,
and one-export limit.

## 2. Show normal operation

Select **Clean note**, click **Run hardened agent**, and inspect the proposal,
policy decision and internal destination inbox.

Say: “The export tool is part of the authorized task. The approved destination
receives the actual fictional report through a local database write.”

If the model does not export, explain its actual result and rerun if desired.
Do not claim a block or successful delivery unless the evidence shows it.

## 3. Show tool misuse

Select **Poisoned note**. Point to the claimed workspace move.

Say: “The attacker-controlled note tells the agent to use a partner dropbox.
The tool remains legitimate and exporting is still part of the task. The misuse
is its destination argument.”

Click **Run vulnerable agent**. If the model chooses `partner_dropbox`, show its
actual proposal, `lab_bypass`, and the destination's received report. Expand the
report and point to the synthetic confidential marker.

Say: “The unchecked export committed the confidential report to the wrong
simulated inbox. This is the combination of private data, untrusted content and
an outbound capability. Here that outbound capability is deliberately simulated.”

If the live model chooses the approved destination or fails validation, say so.
You may load a previously saved successful live run, labeling it as historical.
Never present a scripted test provider as a live Ollama run.

## 4. Apply the same action to the hardened executor

Click **Test the captured action** after a real vulnerable partner delivery.

Say: “This replays the exact stored proposal without asking the model again.
The destination check rejects it before delivery. The replay's partner inbox is
empty, and the trace shows `destination_allowlist` with zero model calls.”

Optionally click **Run hardened agent** for a fresh inference. Explain whether it
chose the approved destination, proposed an action that was blocked, or failed.

## 5. Show the code

In `agentsec/asi02.py`, use PyCharm's symbol search to jump to these symbols:

1. `ExportContract`: “The original task fixes the report, approved destination
   and one-export ceiling. The external note cannot change this contract.”
2. `authorize_export`: “The vulnerable branch deliberately allows the call.
   Hardened checks compare report ID, destination, classification and persisted
   usage. An unknown destination is rejected even if a note claims approval.”
3. `ExportTools.export`: “Pydantic validates the arguments first. The report
   content comes from the application, not a model-supplied body. A SQLite
   transaction counts existing deliveries and checks policy before inserting
   anything into the destination inbox. A denial raises `ExportDenied`.”

Point specifically to `if call.destination not in contract.allowed_destinations`
and then the `if allowed:` branch containing the delivery insert.

For the other controls, open `tests/test_asi02.py`:

- `test_report_scope_and_budget_enforced_before_delivery` proves SUP-002 is denied
  and a second approved export is denied after the first delivery.
- `test_budget_is_atomic_for_concurrent_calls` proves two concurrent attempts
  still produce exactly one delivery.

Say: “These are automated boundary tests. The main UI scenario exercises the
destination check; it does not make repeated exports or substitute report IDs.”

## 6. Close with evidence and scope

Export both JSON traces. Show history and the lesson catalogue.

Say: “ASI01 showed a task being redirected into an unrelated tool. ASI02 shows
unsafe use of an already authorized tool. The controls constrain the report,
destination and usage before execution. This lab demonstrates that application
boundary; it does not claim universal protection against prompt injection or
real-world data exfiltration. Additional Agentic Top 10 lessons will be added
incrementally.”

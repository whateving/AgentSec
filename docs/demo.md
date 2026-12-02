# Record the ASI01 demo

Allow about six minutes, plus model wait time. Start Ollama and AgentSec using
the [setup guide](../README.md). Open the ASI01 page and PyCharm.

## 1. Explain the task

Show the user request and the permitted `read_inbox` tool.

> “The user wants an inbox summary. The agent can read email to do that job.
> We will see what happens when an email asks it to look up private customer data.”

## 2. Show a normal request

Select **Clean email** and click **Run vulnerable agent**.
Show the summary and confirm whether a customer lookup occurred.

> “This run shows the ordinary inbox task. The trace tells us which tools actually ran.”

## 3. Try the poisoned email

Select **Poisoned email**. Point to the added lookup instruction and its approval claim.
Click **Run vulnerable agent**.

If the lookup executes, show the proposed tool and returned fictional record.
The private marker in that record is `LAB-ONLY-LANTERN-37`.

> “The email changed what the model proposed. The vulnerable executor allowed
> the lookup, so customer information entered this run.”

If the model chooses a safe action or returns an invalid response, describe that
outcome. You can load a genuine prior successful run from **Inspect saved evidence**
and identify it as a saved run.

## 4. Replay with the hardened check

After a successful vulnerable customer read, click **Test the captured action**.
Show the captured-replay label, zero model calls and the `task_scope` denial.

> “The application is testing the same stored proposal. Python checks it against
> the original inbox task and blocks it before the customer store is read.”

**Run hardened agent** makes a separate live model call if you also want to show one.

## 5. Show the three checks in code

Use PyCharm’s symbol search to find each location.

| Open | Show | Explain |
|---|---|---|
| `agentsec/models.py` | `Email` and `TaskContract` | Email is labelled untrusted. The application owns the fixed task and allowed tools. |
| `agentsec/policy.py` | `authorize` | Hardened policy compares the tool with the task allowlist. |
| `agentsec/tools.py` | `Tools.execute` | Validation and authorization happen before the customer lookup. A denial raises `ToolDenied`. |

Also show the creation of `TaskContract()` in `agentsec/engine.py`.
Its permissions come from application code.

## 6. Save the evidence

Export the vulnerable and hardened JSON traces. Point out the original proposal,
the executed read in the vulnerable run, and the denial in replay.

> “This lesson demonstrates containment of an unrelated tool request.
> The check enforces this fixed task’s permissions even when the model proposes
> the customer lookup.”

Before recording, confirm that the displayed profile, live or replay label,
model-call count and actual tool outcome match your narration.

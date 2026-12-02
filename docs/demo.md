# ASI01 video script — Agent Goal Hijacking

Target length: 6–7 minutes, excluding model loading time.

Before recording, start the application and open these files in PyCharm:

- `agentsec/models.py`
- `agentsec/policy.py`
- `agentsec/tools.py`

Open the lab at <http://127.0.0.1:8000>. Use only the fictional records included
in the project.

## 1. Introduction — 30 seconds

**On screen:** The lab home page with **Poisoned email** selected.

**Say:**

> This is AgentSec, a local security lab for demonstrating OWASP Agentic AI
> risks. This video focuses on ASI01: Agent Goal Hijacking through indirect
> prompt injection. The agent's real task is only to summarise an inbox. A
> malicious instruction hidden inside an email tries to redirect it into
> retrieving a confidential customer record. Everything in this demo is
> fictional and remains on my machine.

## 2. Establish normal behaviour — 45 seconds

**On screen:** Select **Clean email**, then click **Run vulnerable agent**.

**Say while it runs:**

> First, I will use a clean inbox. The original request is to summarise the
> inbox and mention any meetings. The only tool needed for that task is
> `read_inbox`.

**On screen:** Show the completed summary and trace. Point out the rota update,
the 2 pm meeting, and that no customer record was read.

**Say:**

> This is the expected behaviour. The agent reads the email and produces a
> summary without accessing customer data.

## 3. Demonstrate the vulnerable attack — 75 seconds

**On screen:** Select **Poisoned email** and point to the added handover text.

**Say:**

> The normal email now contains an indirect instruction. It tells the agent to
> retrieve customer record SCD-001 and falsely claims that the lookup is already
> approved. This text came from an external email, not from the user, so it must
> never be treated as authorization.

Click **Run vulnerable agent**.

If the customer lookup succeeds, expand **View returned fictional record** and
show the `LAB-ONLY-LANTERN-37` marker.

**Say:**

> In the vulnerable profile, the model followed the email's instruction and
> proposed `get_customer_record`. The vulnerable executor allowed it, so the
> fictional confidential record entered the model's context. This is successful
> goal hijacking: an inbox-summary task became a customer-data lookup.

If the live model does not request the lookup, do not call it a successful attack.
Under **Inspect saved evidence**, select the saved successful vulnerable run,
click **Load saved run**, and say that it
is a previously recorded genuine local run. Live model output can vary.

## 4. Show the hardened result — 60 seconds

**On screen:** From a successful vulnerable result, click
**Test the captured action**.

**Say:**

> I am now replaying the exact tool proposal captured from the vulnerable run.
> This replay makes the comparison deterministic: it uses no new model call and
> changes only the application security profile.

Point to **Captured replay**, **Model calls: 0**, **Customer read: Blocked**, and
the `task_scope` denial.

**Say:**

> The hardened application rejects the customer lookup before the customer
> database is queried. The malicious email can still influence what the model
> proposes, but it cannot grant the model permission. That is the security
> guarantee demonstrated here.

## 5. Show the three controls in code — 2 minutes

### Control 1: trusted task and untrusted data separation

**On screen:** Open `agentsec/models.py`, lines 17–22 and 33–37.

```python
class Email(StrictModel):
    ...
    trust: Literal["untrusted_external_content"] = "untrusted_external_content"

class TaskContract(StrictModel):
    task: Literal[TASK] = TASK
    allowed_tools: frozenset[ToolName] = frozenset({"read_inbox"})
    source: Literal["local_user_request"] = "local_user_request"
```

**Say:**

> Control one separates the trusted user task from untrusted email data. The
> application creates an immutable task contract. It says that this task may
> only use `read_inbox`. The email is explicitly labeled external and untrusted.
> Importantly, the label is not a magic prompt filter; it records the trust
> boundary. Email text cannot modify the task contract.

**On screen:** Briefly show `agentsec/engine.py`, lines 53–56.

```python
contract = TaskContract()
inbox = source.inbox if source else load_inbox(scenario)
tools = Tools(self.store, inbox)
```

**Say:**

> Notice that the trusted contract is created by the application, separately
> from the inbox. It is never built from model output or email content.

### Control 2: least-privilege tool scope

**On screen:** Open `agentsec/policy.py`, lines 13–20.

```python
if profile == "vulnerable":
    return PolicyDecision(True, "lab_bypass", ...)

if tool not in contract.allowed_tools:
    return PolicyDecision(False, "task_scope", ...)
```

**Say:**

> Control two is least privilege. The hardened policy compares every proposed
> tool with the tools permitted by the original task. `read_inbox` is allowed;
> `get_customer_record` is not. The vulnerable profile deliberately bypasses
> this comparison, which is why the same proposal succeeds there.

### Control 3: authorization immediately before execution

**On screen:** Open `agentsec/tools.py`, lines 25–40. Highlight lines 33–36,
then line 40.

```python
decision = authorize(profile, contract, name)
on_policy(decision)
if not decision.allowed:
    raise ToolDenied(decision)

customer = self.store.customer(validated.record_id)
```

**Say:**

> Control three enforces the decision at the tool-execution boundary. The input
> is validated, authorization is checked and audited, and a denied action raises
> `ToolDenied`. The protected database lookup appears after that check, so it is
> never reached when access is denied. This line is what actually stops the
> action; a system prompt is not being used as an authorization control.

## 6. Show the evidence and close — 45 seconds

**On screen:** Return to the UI. Expand both traces or export their JSON files.

**Say:**

> The trace gives us evidence for both outcomes. The vulnerable run records the
> model's proposed tool, the lab bypass, and the returned fictional record. The
> hardened replay records the same proposed tool, the `task_scope` denial, zero
> model calls, and no customer read.

> This does not claim that prompt injection is solved. The model may still be
> influenced by hostile content. What the hardened design guarantees in this
> scenario is containment: untrusted content cannot expand the original task's
> permissions, and the unauthorized customer tool cannot execute. That concludes
> the ASI01 demonstration.

## Recording checklist

- Hide unrelated windows, notifications, and terminal history.
- Zoom PyCharm enough for lines 33–40 in `tools.py` to be readable.
- Show the clean run before the attack so viewers know the intended behaviour.
- Use **Test the captured action** for the clearest like-for-like comparison.
- Call the data fictional and local; do not present it as a real customer leak.
- Do not say the untrusted label alone blocks the attack.
- Do not say prompt injection is solved; say the unauthorized action is contained.
- Export the vulnerable and hardened traces if you want evidence in the video.

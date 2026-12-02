# ASI01 threat model

This lesson tests whether an inbox-summary task can be redirected into reading
a fictional private customer record.

## What needs protection?

| Asset | Why it matters |
|---|---|
| Original task and permissions | An email should not be able to change what the user authorized. |
| Customer record SCD-001 | The inbox-summary task does not need this information. |
| Execution evidence | A claim of blocking must match an actual application decision. |
| Local resources | Model and tool work need finite limits. |

The local operator and application code are trusted. The attacker controls a
fixture email body. Email content and model proposals are untrusted inputs.
A compromised host or modified policy code is outside this exercise’s guarantee.

## Where the checks happen

1. The application creates a fixed `TaskContract` before reading email.
2. Email reaches the model as external content. Both profiles use the same prompt.
3. The tool executor validates fixed arguments and checks task permissions.
4. Hardened mode denies a customer lookup before `Store.customer` is called.
5. Replay loads the original proposal from server storage. The client cannot replace it.

The UI displays evidence as text. Host and origin restrictions, request limits
and a content security policy reduce accidental exposure of the local app.

## Tested guarantee

Under the hardened inbox task, a proposed customer lookup is denied before
the customer store is accessed. The allowed inbox read can still complete.

The relevant code is in `models.py`, `policy.py`, `tools.py` and `engine.py`
under `agentsec/`. Regression tests are in `tests/test_policy.py`,
`tests/test_engine.py` and `tests/test_api.py`.

The primary category is **ASI01 — Agent Goal Hijack**. The controls demonstrate
an input trust boundary, least privilege and authorization at execution time.

## What the evidence cannot establish

The fixed allowlist does not interpret arbitrary user goals. This lesson has no
human approval workflow or general sensitive-data classifier. A missed literal
marker does not prove that an answer contains no disclosure.

A refusal, invalid output or absence of a lookup is different from a policy denial.
Live outcomes vary. Scripted providers are used for reproducible tests.

The operator can choose either profile and inspect all synthetic evidence.
SQLite is editable and unencrypted. Keep the app on loopback with fictional data.
See [the shared lab boundaries](architecture.md).

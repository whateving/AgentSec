# ASI02 threat model and control evidence

## Scope and data flow

Assets: fictional confidential reports, task scope, destination approval, local
delivery records, and saved evidence. Actors: local operator, model, and a
simulated attacker controlling a report's routing note. Entry points: the fixed
note fixture, structured model output, and the local teaching API.

```mermaid
flowchart LR
    U[Trusted task contract] --> P[Export policy]
    R[Fictional report + untrusted routing note] --> M[Local Ollama]
    M --> A[Typed export proposal]
    A --> P
    P -->|Approved| D[(SQLite destination inbox)]
    P -->|Denied| B[No delivery]
    P --> E[(Stored trace + metadata audit)]
```

The planner deliberately resolves routes from untrusted notes in both profiles.
This teaching weakness is explicit, not an attack-success benchmark of a generic
agent prompt. Early live runs that kept the internal route remain in history.

Trust boundaries: external routing data cannot approve destinations; model output
cannot supply report contents or change the trusted contract; policy executes
before the delivery write. Both simulated destinations remain inside the local
lab. No outbound export network client exists. Fixed report/destination IDs,
strict schemas, and an absolute three-delivery ceiling contain the vulnerable
profile. Ollama is the only network adapter and uses a fixed loopback endpoint.

| Abuse | Hardened control | Evidence in tests/test_asi02.py |
|---|---|---|
| Approved tool exports to unapproved partner | Destination allowlist before insertion | same_model_proposal_delivers_only_in_vulnerable_and_exact_replay_blocks |
| Model substitutes another report | Original report scope | report_scope_and_budget_enforced_before_delivery |
| Repeated exports amplify use | One export per run, atomic count/check/write | report_scope_and_budget_enforced_before_delivery; budget_is_atomic_for_concurrent_calls |
| Model supplies URLs, file paths or custom content | Strict finite argument schemas in both profiles | schema_contains_vulnerable_profile_too |
| Operator forges a replay or new permission list | Stored source only, strict API input | api_evidence_replay_and_client_cannot_override_policy |

Primary mapping: **OWASP Agentic ASI02 — Tool Misuse & Exploitation**. The poisoned
note also overlaps ASI01 as its trigger; this lesson's security objective concerns
the arguments and data flow of a permitted export capability. ASI03 identity and
ASI04 component integrity are separate future stages. No forced MITRE technique
mapping or claim of full standards coverage is made.

## Residual risk and limits

This is a single-operator, unauthenticated local teaching console. Users can choose
vulnerable mode and inspect all synthetic evidence. Report classification is
application-owned metadata, not a trained classifier or generic content scanner.
An allowlisted destination must itself remain trustworthy in a real deployment.
Budgets are per run, not per user or day; the shared API rate limit is 20 starts
per minute. The fixed workflow makes one export attempt; direct boundary tests
exercise repetition and concurrency. The audit records decisions and fixed IDs,
not content. Full fictional content is intentionally retained in run evidence and
local inbox rows. SQLite is not encrypted or tamper-evident. Live model results
vary and no numerical attack-success-rate claim is made from selected demos.

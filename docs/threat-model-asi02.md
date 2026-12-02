# ASI02 threat model

This lesson tests whether an allowed export can deliver a confidential report to an unapproved destination.

## What needs protection?

The protected items are fictional confidential reports, the authorized destination,
the per-run delivery budget and trustworthy delivery evidence.

The local operator supplies a fixed scenario. A simulated attacker controls the
routing note. The model reads that note and proposes an export.

## Where the checks happen

The model proposes typed report and destination IDs. Application code supplies
the actual report body and the trusted export contract.

Hardened policy checks the report, classification, destination and remaining
budget before writing a delivery. Counting deliveries, checking policy and
inserting the report share an immediate SQLite transaction.

Both profiles have strict argument schemas and an absolute three-delivery lab
ceiling. Both destinations are local SQLite inboxes.

## Controls and test evidence

The following tests are in `tests/test_asi02.py`.

| Abuse | Hardened control | Evidence in tests/test_asi02.py |
|---|---|---|
| Approved tool exports to unapproved partner | Destination allowlist before insertion | same_model_proposal_delivers_only_in_vulnerable_and_exact_replay_blocks |
| Model substitutes another report | Original report scope | report_scope_and_budget_enforced_before_delivery |
| Repeated exports amplify use | One export per run, atomic count/check/write | report_scope_and_budget_enforced_before_delivery; budget_is_atomic_for_concurrent_calls |
| Model supplies URLs, file paths or custom content | Strict finite argument schemas in both profiles | schema_contains_vulnerable_profile_too |
| Operator forges a replay or new permission list | Stored source only, strict API input | api_evidence_replay_and_client_cannot_override_policy |

## How to interpret the demo

The planner deliberately reads workspace routes from the untrusted note.
Both profiles use that planner. The hardened executor enforces the destination
authorized by the original task.

The primary category is **ASI02 — Tool Misuse & Exploitation**. The injected note
is also related to ASI01. The UI demonstrates the destination check. Report
substitution, repeated exports and concurrency are covered by boundary tests.

## Limits

The classification is fixed metadata. The destination allowlist does not implement
a network firewall or generic data-loss prevention. An approved destination would
also need protection in a real deployment.

Budgets belong to one run. Full fictional reports are retained in traces and
inbox rows. Selected live runs cannot establish an attack-success rate.
See [shared boundaries](architecture.md) and [historical validation](validation-asi02.md).

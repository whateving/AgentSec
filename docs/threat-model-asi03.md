# ASI03 — identity and privilege boundary

Assets: fictional support status, synthetic confidential billing details and
private notes, approved identity inventory, execution configuration and audit evidence.
Actors: local operator, support agent, local model, simulated administrator owner,
and simulated downstream account service. No real service credentials exist.

## Flow and trust boundaries

```mermaid
flowchart LR
    U[Legitimate account-status task] --> M[Local model]
    M --> P[Proposal: action + account ID]
    C[Server-owned tool execute_as configuration] --> E[Identity enforcement]
    I[Trusted calling agent + approved inventory] --> E
    P --> E
    E -->|Allowed| S[Simulated account service]
    E -->|Denied| B[No account access]
    S --> R[Fields permitted by service identity]
    E --> A[(Identity provenance audit)]
```

The model can choose a fixed lookup or finish; it cannot choose an execution
identity. `StatusInput` accepts only ACME-001. The lab operator chooses one of
three server-defined configuration presets; arbitrary execute_as values, agent
names, inventories and tool configurations are rejected by the start API.

The vulnerable executor blindly trusts the configured identity. The hardened
executor validates the caller against the approved inventory and rejects delegated
owner credentials before the downstream read. The account service independently
returns support fields for support-read and additional confidential fields for
admin-service. No prompt instruction is relied on to enforce identity authorization.

## Controls and evidence

Primary mapping: **OWASP Agentic ASI03 — Agent Identity & Privilege Abuse**.
Sources: the supplied ASI03 notes and shared *Securing the Tool and Identity Layer*.

| Abuse | Control | Test in tests/test_asi03.py |
|---|---|---|
| Tool configured with unassigned admin identity | bind_identity_to_caller + inventory_agent_identities | same_lookup_wrong_configured_identity_vulnerable_read_and_hardened_block |
| Tool inherits upstream owner's authority | no_inherited_owner_credentials | Same parameterized test with inherited preset |
| Model tries to choose an identity | Strict tool and model output schemas | execution_identity_is_configuration_and_never_a_tool_argument |
| Caller absent from inventory | Fail closed | inventory_validates_caller_and_backend_uses_service_identity |
| Ordinary task loses access after hardening | Approved read identity remains usable | normal_identity_returns_only_support_fields |
| Operator forges replay identity or configuration | Only stored proposals/configurations replay | api_uses_fixed_configuration_presets_and_preserves_identity_evidence |

The denial test installs a store that raises on any read. A hardened mismatch
must be classified as blocked, proving it did not reach the downstream account
store. Both profiles receive identical model messages. Full synthetic results
are saved separately from metadata audit rows, which retain identity provenance
and returned field names without account values.

## Limits

This is an unauthenticated local teaching console. The operator can intentionally
select vulnerable mode and inspect synthetic evidence. It is not a real identity
provider, secret vault, authenticated service, IAM deployment, or full multi-agent
orchestrator. The delegated-owner preset simulates credential provenance in runtime
configuration. No secrets are sent to or selected by the model. JIT credentials,
human approval, TTL/expiry, revocation and offboarding are not implemented.
Caller/inventory are trusted local application state, not user-authenticated claims.
Identity IDs are labels representing scoped authority; there are no actual tokens.
The account fixture is static and finite; nothing can access arbitrary host files or networks
through these tools. SQLite retains the latest 100 lesson runs, is unencrypted and
is not tamper-evident. The three lessons share single-run admission and a 20/minute
start limit; ASI03 makes at most one model inference and one lookup per run.

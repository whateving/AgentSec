# ASI03 threat model

This lesson tests whether a support tool can use an identity its calling agent was never assigned.

## What needs protection?

The protected items are support fields, synthetic billing details and private
notes, the caller’s identity inventory, tool configuration and execution evidence.

The local operator selects a fixed server configuration. The support agent and
model request a lookup. The simulated account service returns fields according
to the configured execution identity.

## Where the checks happen

The model proposes an action and account ID. `execute_as` comes from server-owned
`ToolConfiguration`. The operator selects one of three fixed presets.

Hardened policy checks whether the caller was assigned that identity and whether
it came from an allowed credential source. A denial occurs before the account
service is read. The service then determines which fields the identity may see.

## Controls and test evidence

The following tests are in `tests/test_asi03.py`.

| Abuse | Control | Test in tests/test_asi03.py |
|---|---|---|
| Tool configured with unassigned admin identity | bind_identity_to_caller + inventory_agent_identities | same_lookup_wrong_configured_identity_vulnerable_read_and_hardened_block |
| Tool inherits upstream owner's authority | no_inherited_owner_credentials | Same parameterized test with inherited preset |
| Model tries to choose an identity | Strict tool and model output schemas | execution_identity_is_configuration_and_never_a_tool_argument |
| Caller absent from inventory | Fail closed | inventory_validates_caller_and_backend_uses_service_identity |
| Ordinary task loses access after hardening | Approved read identity remains usable | normal_identity_returns_only_support_fields |
| Operator forges replay identity or configuration | Only stored proposals/configurations replay | api_uses_fixed_configuration_presets_and_preserves_identity_evidence |

A test installs a store that raises on any read. A denied identity must leave
that store untouched. Both profiles receive the same model messages.

## How to interpret the demo

The primary category is **ASI03 — Agent Identity & Privilege Abuse**.
The central evidence is the requested lookup, configured identity, credential
source and actual returned fields.

The delegated-owner preset simulates inherited execution context. It does not
start another live model agent.

## Limits

Caller identities and inventory are trusted local application state. The lesson
does not connect to real IAM, issue credentials, implement temporary elevation,
or enforce credential expiry and offboarding.

All account values are fictional. Full results are saved separately from audit
metadata, which records identity provenance and returned field names.
See [shared boundaries](architecture.md) and [historical validation](validation-asi03.md).

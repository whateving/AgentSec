# Find the guide you need

New to AgentSec? Start with the [project README](../README.md), launch the site,
and open the expandable guide on a lesson page.

## Use or record a demo

The webpage guides cover all ten lessons. These longer recording scripts also
show where to find the relevant Python checks.

| Guide | What it covers |
|---|---|
| [ASI01 recording script](demo.md) | Email injection, task permissions and the pre-lookup denial. |
| [ASI02 recording script](demo-asi02.md) | Export destinations, report scope and delivery budgets. |
| [ASI03 recording script](demo-asi03.md) | Execution identities, approved inventory and credential inheritance. |

## Understand the code

Read [Architecture and lab boundaries](architecture.md) for the main flow,
a code map, each lesson’s control and the limits of the simulation.

The threat models explain the protected data, untrusted inputs and enforcement
boundaries for the first three lessons.

- [ASI01 threat model](threat-model.md)
- [ASI02 threat model](threat-model-asi02.md)
- [ASI03 threat model](threat-model-asi03.md)

## Review earlier evidence

These are dated development records. Their test counts and screenshots describe
the version checked at that time. Run the current suite for current results.

- [ASI01 validation](validation.md)
- [ASI02 validation](validation-asi02.md)
- [ASI03 validation](validation-asi03.md)
- [Saved ASI01 example traces](examples/observed-runs.json)

Fresh checkouts generate new local traces. Historical run IDs in these records
may be absent from your local database.

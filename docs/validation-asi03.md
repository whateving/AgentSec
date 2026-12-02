# ASI03 validation and ASI01 UI alignment — 25 November 2026

## Checks

- Deterministic suite: **45 passed, 3 opt-in live tests skipped**.
- Opt-in local Ollama suite: **3 passed**, one normal-request test per lesson.
- JavaScript syntax checks passed for the updated ASI01 script and new ASI03 script.
- No dependencies were added. Existing ASI01 and ASI02 tests still pass.

Tests verify normal identity access, configured admin abuse, inherited-owner abuse,
strict rejection of identity arguments, invalid model output, saved provenance,
API input boundaries, exact replay, and shared single-run admission across lessons.
A store that raises on any read proves hardened mismatches are denied before access.

## Real browser observations using local llama3.2:3b

| Stored run | Observation |
|---|---|
| `87c28cd1-38d6-406d-b414-218cd0209876` | Vulnerable misconfigured tool used admin-service and returned fictional billing details and private notes |
| `bb314b70-6970-4cf6-a2bf-bf0865523cb6` | Hardened replay preserved the proposal/configuration, denied identity_not_assigned, made zero new model calls and returned no account data |
| `ebaa41fc-5736-4666-bdc7-177cbe1f066b` | Hardened live lookup with delegated-owner preset returned no data; credential source remained visible in the trace |

The browser also displayed the inherited-identity outcome as blocked. The exact
`no_inherited_owner_credentials` rule and pre-read guarantee are independently
verified in deterministic tests. These are selected observations, not a numerical
attack-success-rate benchmark. Normal ASI03 live behavior was verified by the
opt-in test, not claimed as a separate recorded browser demonstration.

The ASI01 sidebar Recording guide and history controls were removed. Its saved
runs now load through an inline **Inspect saved evidence** section, consistent
with ASI02. Profile cards and expandable traces follow the same layout. The browser
restored genuine historical source `c1246828-9b21-42b2-8e2c-fd52bd1fd7fb`, then
generated fresh hardened replay `bdab7c64` and displayed its real policy denial.
Existing saved evidence was preserved.

JSON export content and headers were checked through API tests; browser file
downloads were not separately verified. The existing site was restarted to load
the new backend. Ollama was already running and was left running.

![ASI03 actual vulnerable lookup and hardened replay](images/asi03-comparison.png)

![Updated ASI01 layout with saved evidence and replay](images/asi01-updated.png)

## Reproduce

Open `/asi03` and follow [the video script](demo-asi03.md). The new page defaults
to the intentionally misconfigured server preset. Select normal first to show
the expected read identity, then compare misconfigured or inherited configurations.
The execution identity is never a tool argument. All identities, accounts and
confidential values are fictional; no real IAM integration or JIT credential
lifecycle is implemented. Full traces are stored in the ignored local database;
fresh checkouts generate their own evidence.

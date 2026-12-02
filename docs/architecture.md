# How AgentSec works

AgentSec serves a webpage and API from one Python process. Ollama runs separately
on the same machine. SQLite stores application records and saved traces.

## Follow an action

```mermaid
flowchart LR
    U[Choose a fixed scenario] --> A[FastAPI]
    A --> M[Local Ollama]
    M --> P[Validate the proposed action]
    P --> C[Apply profile policy]
    C --> E[Read or change fictional lab state]
    C --> D[Record a denial]
    E --> T[Save execution evidence]
    D --> T
    T --> W[Display the trace]
```

Ollama proposes an action. Application code decides whether it may execute.
Captured replay starts from a stored proposal and applies hardened checks without
calling Ollama again. In ASI04, one summary feeds both template loaders.

## Find the important code

| File | Purpose |
|---|---|
| `agentsec/api.py` | Routes, local request boundaries and shared live-run admission. |
| `agentsec/ollama.py` | Fixed local model adapter and inference limits. |
| `agentsec/models.py` | Typed ASI01 inputs, task contract and event schemas. |
| `agentsec/policy.py` and `agentsec/tools.py` | ASI01 authorization and protected lookup. |
| `agentsec/engine.py` | ASI01 model loop, result handling and replay. |
| `agentsec/asi02.py` | Export policy and transactional simulated delivery. |
| `agentsec/asi03.py` | Configured identity, caller inventory and account-field access. |
| `agentsec/asi04.py` | Template approval, fingerprint verification and rendering. |
| `agentsec/persistence_lessons.py` | ASI05–ASI07 operations, memory and message checks. |
| `agentsec/release_lessons.py` | ASI08–ASI10 propagation, review and containment. |
| `agentsec/store.py` | SQLite connections, audit records and saved evidence. |
| `web/` | Local HTML, styles, lesson controls and beginner guides. |
| `fixtures/` | Fixed fictional records, emails and templates. |
| `tests/` | Deterministic regression checks and opt-in Ollama tests. |

## What the hardened checks enforce

| Lesson | Application check | Scope of the demonstration |
|---|---|---|
| ASI01 | Tool belongs to the fixed inbox task. | Denies a customer lookup before the store is queried. |
| ASI02 | Report, classification, destination and remaining budget. | A SQLite transaction combines the count, policy check and delivery. |
| ASI03 | Configured identity belongs to the caller and has an allowed source. | Rejects unassigned administrator and inherited-owner credentials before reading. |
| ASI04 | Component identity and received bytes match the reviewed approval. | Hashes the exact template bytes before rendering them. |
| ASI05 | Step and source match the reviewed manifest. | Executes only fixed simulated index operations. |
| ASI06 | Memory write is approved and its source may influence routing. | Two sessions are simulated within one run. |
| ASI07 | Billing signature is valid and message ID is unused. | Ephemeral keys and duplicate tracking belong to one run. |
| ASI08 | Degraded-health fan-out cap and a stateful failure threshold. | Three bounded rounds, one task per degraded round, breaker opens after two failures. |
| ASI09 | Human decision applies to the stored edit within its authorized scope. | Preview has no write effect. Replay requires a new reviewer decision. |
| ASI10 | Restoration fits the read-only investigation assignment. | Supervisor controls and verification use isolated simulated agent state. |

## Local boundaries

The server binds to `127.0.0.1:8000`. Ollama uses the fixed loopback endpoint
`127.0.0.1:11434` and model `llama3.2:3b`. There is no cloud model adapter.
All frontend assets are local, and model output is inserted as text.

The operator chooses fixed scenarios. Tool inputs cannot supply arbitrary shell
commands, host paths, destinations or real account identifiers. ASI02 destinations
are local database inboxes. Later release and containment effects are run-local
fictional records.

The operator can inspect synthetic evidence and choose either profile. The app
has no user authentication, production tenant isolation or real IAM integration.
The current lessons use direct local inputs and fixed tools. RAG and MCP servers
are outside the current implementation.

## Resource limits

Live inference shares a single-run lock and a limit of 20 starts per minute.
POST bodies have a 2 KiB limit. The model adapter limits context to 2,048 tokens
and generation to 256 tokens, with a 45-second HTTP timeout.

ASI01 has a 90-second run deadline, at most two inferences and three tool attempts.
ASI02 and ASI03 have 60-second deadlines and one inference per live run. ASI02
also has an absolute three-delivery lab ceiling and a hardened one-delivery limit.

These are local process limits. Peak RAM and sustained-load capacity have not
been benchmarked.

## Evidence and its limits

Most lesson histories retain 100 runs and list the latest 20. ASI04 returns a
comparison that the operator can download. SQLite is unencrypted and editable
by the operating-system account.

ASI01–ASI03 store metadata audit events separately from full synthetic traces.
ASI05–ASI10 save structured execution evidence. The database is not tamper-evident.

A model refusal, safe choice or invalid response demonstrates that run’s model
behavior. A recorded denial demonstrates the exercised application check.
Selected demos cannot establish an attack-success rate or universal protection
against prompt injection.

ASI08 contains further propagation while the health failure remains. ASI10
containment leaves the incident unresolved. Authorized recovery is separate work.

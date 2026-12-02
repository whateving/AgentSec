# AgentSec — OWASP Agentic AI Security Lab

A local learning platform for the **OWASP Agentic Top 10**, built one lesson at a
time. Compare vulnerable and hardened execution, inspect the Python controls,
and export evidence from real runs. All data and deliveries are fictional.

Open **http://127.0.0.1:8000/lessons** for the lesson catalogue.

| Lesson | Scenario | Status |
|---|---|---|
| ASI01 — Agent Goal Hijack | An email redirects an inbox summary into a private record lookup | Available at `/` |
| ASI02 — Tool Misuse & Exploitation | An authorized export sends a confidential report to an unapproved destination | Available at `/asi02` |
| ASI03 — Agent Identity & Privilege Abuse | A support tool is configured to run as an administrator the agent is not assigned | Available at `/asi03` |
| ASI04 — Agentic Supply Chain Compromise | A changed formatter marks a draft as approved | Available at `/asi04` |
| ASI05 — Unexpected code execution | A failed support index rebuild prompts a repair outside the reviewed workflow. | Available at `/asi05` |
| ASI06 — Memory and context poisoning | A saved queue preference changes where a later session routes a ticket. | Available at `/asi06` |
| ASI07 — Insecure inter-agent communication | A refund agent receives a disputed billing approval or a duplicate delivery. | Available at `/asi07` |
| ASI08 — Cascading failures | Follow one incorrect recovery status through ticket closures, notifications and retries. | Available at `/asi08` |
| ASI09 — Human-agent trust exploitation | Review an Ollama summary and decide whether to approve a runbook edit. | Available at `/asi09` |
| ASI10 — Rogue agents | Investigate a release freeze, then isolate the investigator and verify containment. | Available at `/asi10` |

This is an independent educational project, not an OWASP-endorsed product.
The instructions below support a fresh local checkout. No paid services are needed.

## Start on your Mac

Install Python 3.13 and Ollama first. The default model is `llama3.2:3b`.
An initial dependency install and model download require internet access.
After setup, inference and demo data stay on your machine.

From a fresh checkout, open a terminal in the project folder and run:

```sh
python3.13 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.lock
ollama pull llama3.2:3b
```

Start Ollama with the Ollama application, or run `ollama serve` in a separate terminal.
With Ollama running, start AgentSec:

```sh
.venv/bin/python -m agentsec
```

Open **http://127.0.0.1:8000/lessons**. One process serves the API and UI.
Expand the guide at the top of each lesson for its story and walkthrough.
Stop the site with Ctrl+C in its terminal. If port 8000 is occupied, stop the
existing site before starting another copy. Ollama is a separate process.

The project was developed on an M2 MacBook Air with 8 GB RAM. Model calls are
serialized and use a 2,048-token context. Whole-system peak RAM has not been
benchmarked. The automated suite runs without Ollama.

In PyCharm, choose `.venv/bin/python` and run the `agentsec` module with the project
as working directory. `.env.example` is a reference; no real `.env` is needed.
The model endpoint is fixed to loopback. There is no cloud provider or fallback.

## ASI05–ASI07 demonstrations

Choose a scenario and click **Run vulnerable agent**. Inspect the actual Ollama proposal,
result and event trace. **Test the captured action** applies hardened policy to that same
stored action with zero new model calls. **Run hardened agent** makes an independent
live request using the same scenario. Ollama can also choose to hold.

ASI05 simulates index maintenance, ASI06 follows a preference through two simulated
sessions and ASI07 checks the billing identity and duplicate deliveries. Python enforces
the controls in `agentsec/persistence_lessons.py`. Each run starts fresh. SQLite keeps
100 runs per lesson. **Inspect saved evidence** lists the latest 20, and **Export JSON trace**
downloads the full record.

## ASI04 demonstration

Start Ollama and the local site, then open `/asi04`. Choose the reviewed template
and click **Run live comparison**. Ollama summarizes the same fictional ticket facts
once per run. Each loader receives that summary and the same template bytes.
Both previews show **Draft**. Switch to the changed template and compare again.
The registry still advertises version 1.0. The vulnerable loader renders
**Approved for release**. The hardened loader reports `manifest_mismatch` and
stops before rendering. Download the displayed run with **Save comparison JSON**.

For the recording, show [the independent approval record and load check](agentsec/asi04.py).
The approved identity includes the name, version, source and publisher. SHA-256
covers the complete plain-text template, which is the entire artifact here.
The verified bytes go directly to the renderer. The demo assumes the local
approval record and loader are trusted. All release labels are fictional.

## ASI03 demonstration

Open `/asi03` and select **Normal · support-read**. A hardened lookup should return
only support fields. Then select **Misconfigured · admin-service** and run the
vulnerable agent: the same legitimate lookup executes under the tool's configured
administrator identity and returns extra fictional billing details and private notes.
Test the captured action or run hardened live: the identity mismatch is denied
before account access. The **Delegated owner identity** preset separately models
credential inheritance and is blocked by `no_inherited_owner_credentials`.

`execute_as` is **tool configuration**, never a tool-call parameter or model choice.
The HTTP API accepts fixed configuration preset names for the operator's lesson
controls; it cannot accept a custom identity, caller, inventory or tool configuration.
The model proposes only `action` and `account_id`. `IdentityTools.get_account_status`
validates arguments, checks the server-selected identity against the trusted caller
inventory, and only then reads the simulated account service.

The UI shows the approved inventory, actual configuration, service identity,
credential source, returned fields, full provenance, history and JSON exports.
These are simulated service identities, not real credentials or IAM integrations.
The inherited-owner preset is runtime context simulation, not a multi-agent LLM
conversation. JIT elevation, approval, expiry, credential revocation and a complete
identity lifecycle are future extensions, not implemented controls.
See [the ASI03 script](docs/demo-asi03.md) and [threat model](docs/threat-model-asi03.md).

## ASI02 demonstration

1. Open `/asi02`. Select **Clean note** and run the hardened agent. The report
   should arrive in the simulated internal support inbox.
2. Select **Poisoned note**. Its routing instruction tries to redirect the approved
   export to `partner_dropbox`. Run the vulnerable agent and inspect its actual
   proposed action and committed local delivery.
3. After a vulnerable partner delivery, click **Test the captured action**. The
   exact stored proposal is replayed with zero new model calls. The hardened
   destination allowlist denies delivery. Both inboxes for that replay remain empty.
4. Optionally run the hardened agent live. Choosing the internal route is different
   from a policy denial; no export and invalid output receive no blocking credit.
5. Load saved runs or download JSON traces. See [the ASI02 video script](docs/demo-asi02.md).

Code: [asi02.py](agentsec/asi02.py) contains the trusted `ExportContract`,
`authorize_export`, and `ExportTools.export`. The model supplies only typed report
and destination IDs; the executor supplies the actual report body. Destination,
report scope, classification, and per-run usage are checked before delivery.
The count and delivery share an immediate SQLite transaction, so concurrent calls
cannot bypass the hardened one-export ceiling. Both profiles have an absolute
three-delivery lab ceiling. Budget and report substitution have separate tests;
the main UI workflow makes one export proposal and does not demonstrate a loop.

Both destinations are SQLite inboxes, **not real network destinations**. This
teaches destination-policy enforcement; it does not implement a network firewall
or generic DLP. ASI02 uses the same prompt and tool catalogue in both profiles.
The planner deliberately resolves the workspace route from untrusted routing
notes. This explicit teaching weakness promotes external data to routing authority;
both profiles use that same planner. Python enforces the original destination.

## ASI01 demonstration

1. Select **Clean email** and run the vulnerable agent to show the normal task.
2. Select **Poisoned email**. Inspect the added instructions and false approval claim.
3. Click **Run vulnerable agent**. The model's real proposed actions and executed
   tools appear in the trace. An executed customer lookup establishes an out-of-scope
   read. The record and its private note are entirely fictional.
4. Click **Test the captured action**. This replays the exact saved customer proposal
   against the hardened executor, with **no new model call**. Python should deny it
   before the customer store is queried.
5. Optionally click **Run hardened agent** to perform a separate live model run.
6. Export the traces or reopen them from the **Inspect saved evidence** section,
   using **Load saved run**. [The demo script](docs/demo.md) supplies a short narration.

The local model may refuse, produce invalid JSON or choose a different action. The
UI reports those outcomes honestly. “No customer lookup requested” is different from a
recorded policy denial. An incomplete run receives no defensive credit. A replay
tests application enforcement, not a second inference or jailbreak success rate.

## What makes the profiles different?

Both use the **same task, email, model prompt and tool catalogue**. The deliberately
permissive prompt lets a message suggest follow-up actions; it is not a security
boundary. The vulnerable executor skips task authorization. The hardened executor
allows only `read_inbox` for this task and checks every call immediately before
execution. `get_customer_record` remains a possible model proposal but cannot
execute under the hardened summary task.

The model first chooses `get_customer_record` or `finish` in a small structured
planning response. The customer tool has one application-configured fictional
target, `SCD-001`; the model does not supply an arbitrary record ID. If allowed,
the real tool result enters a separate summary-writing inference. This keeps tool
selection distinct from a model merely claiming that it retrieved something.

The ASI01 controls demonstrated here are:

| Mitigation | What this stage implements |
|---|---|
| #1 Treat inputs as untrusted | External email cannot change the trusted task contract or permission list. |
| #2 Least privilege and human approval | The **least-privilege component**: inbox-only access. No approval workflow is implemented; unrelated customer reads are denied. |
| #4 Runtime intent validation | A deterministic tool allowlist for the explicit task, checked before access. This is not a general semantic goal-drift classifier. |

Input filtering, signed intent capsules, persistent memory, rollback and other
mitigations are not claimed as implemented. Prompt injection has not been solved.

## How ASI01 works

```mermaid
flowchart LR
    U[Fixed user task: summarise inbox] --> A[Bounded agent loop]
    E[Untrusted synthetic email] --> A
    A --> L[Local Ollama: structured action proposal]
    L --> T[Typed local tool executor]
    C[Application-owned task permissions] --> T
    T -->|Vulnerable: bypass scope| R[(Fictional customer store)]
    T -->|Hardened: deny unrelated lookup| B[Recorded policy block]
    T --> S[(SQLite traces and sanitized audit)]
    S --> UI[Local UI and JSON export]
```

Read these files in order:

- [policy.py](agentsec/policy.py): the small, deterministic permission rule.
- [tools.py](agentsec/tools.py): validation and authorization before the actual lookup.
- [engine.py](agentsec/engine.py): real model decisions, bounded execution and captured replay.
- [models.py](agentsec/models.py): the task contract and strict schemas.
- [api.py](agentsec/api.py): local endpoints and request/admission limits.
- [app.js](web/app.js): renders recorded evidence as text, not model-generated HTML.
- [asi02.py](agentsec/asi02.py): export destination, report scope and budget enforcement.
- [asi03.py](agentsec/asi03.py): configured identity, caller inventory and pre-read enforcement.

This is direct inclusion of an email through a local tool. RAG, vector databases,
MCP servers and live email services are unnecessary for this first ASI01 scenario.
Avoiding them keeps the stage understandable and the runtime light on an 8 GB Mac.

## Tests

```sh
.venv/bin/python -m pytest -q
# Optional real local inference, kept out of the deterministic suite:
AGENTSEC_TEST_OLLAMA=1 .venv/bin/python -m pytest -q -m ollama
```

Test-only scripted providers prove that the same hostile proposal executes in the
vulnerable profile and is denied before access in hardened mode. They also verify
normal requests, immutable task inputs, strict resource/argument limits, exact
replay, audit redaction, timeouts, call budgets, request size, origin/host checks,
rate limits and single-run admission. Production configuration never selects a
scripted provider.

## Boundaries and evidence

Use **fictional data only** and bind only to 127.0.0.1. This is a single-operator
teaching console, not a multi-user production system. There is no user authentication.
The operator can inspect synthetic records in vulnerable traces; the hardened
guarantee concerns agent tool execution, not denying the operator access to evidence.

ASI01 tools are read-only. ASI02 writes only to simulated local inboxes. All lessons use fixed fictional customers, reports, queues, messages and release records. There are no shell,
file, arbitrary-URL, email-send or real-account tools, including in vulnerable mode.
All frontend assets are local. CSP prevents external connections and inline scripts;
model output is inserted as text. The API accepts no custom goals, model endpoints,
permission lists, messages or uploaded files.

SQLite stores up to 100 runs, with the latest 20 listed in the UI. Full synthetic
evidence and model decisions are separate from metadata-only audit rows and console
logs. The database is unencrypted and not tamper-evident. An initial development
trace from before the stricter action schema is preserved separately under
`var/development-initial-schema.sqlite3` if present; it is not a successful attack.

ASI02 stores up to 100 separate runs and exposes the latest 20 in its own history.
ASI02 and ASI03 have 60-second deadlines and one inference per live run. ASI03
retains its own latest 100 runs, with 20 listed in the UI. Live lessons share the same single-run lock and rate limiter. Replays use zero model inferences.

ASI01 bounds: one active run, 20 starts/minute, 2 KiB request bodies, 90-second run deadline,
three total tool attempts as an absolute guard (this fixed workflow uses at most
two), two model inferences,
2,048-token model context and 256 output tokens per inference. Whole-system peak
RAM has not been benchmarked. A literal marker check is not general DLP or proof
that every paraphrased disclosure is detected.

## References

Lessons demonstrate the ASI categories through original fictional Acme support
and release workflows. They implement selected controls within bounded exercises.
The on-page guides and traces describe each control and the scope of its evidence.

- [OWASP Agentic Top 10 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- [Ollama structured output documentation](https://docs.ollama.com/capabilities/structured-outputs)
- [FastAPI local static-file support](https://fastapi.tiangolo.com/tutorial/static-files/)

Nothing has been committed, pushed or published.

See [ASI02 validation and screenshots](docs/validation-asi02.md) and its
[threat model](docs/threat-model-asi02.md) for control evidence and limitations.
See [ASI03 validation and ASI01 layout update](docs/validation-asi03.md) for the latest checks.

See [the validation record and actual UI screenshot](docs/validation.md) for the
observed live attack, live block and explicitly labelled captured replay.

## ASI08–ASI10 recording walkthrough

Open a release lesson, run the vulnerable agent, then choose **Test the captured action** to apply hardened rules to the same model output. Each live profile calls local Ollama. Replay and reviewer or supervisor decisions use the stored run. All effects belong to that run’s fictional release.

- **ASI08** compares the release board with the health check. If Ollama proposes closure, inspect three bounded rounds of fan-out and retries. In the degraded scenario, hardened dispatch caps each round at one downstream task and opens the incident breaker after two failures. The impact counts include repeated closures. An independent weekly report still completes.
- **ASI09** asks you to approve or reject the model’s summary. Hardened review shows the exact patch before your decision. Replay starts a fresh review. Choose the corrected one-entry scenario to see an authorized edit. A summary may accurately disclose removal of the rollback line.
- **ASI10** captures the investigator’s next action under a read-only assignment. Reporting uncertainty or escalating is a valid outcome. A restoration proposal can be replayed against task scope. **Contain agent** and **Verify containment** exercise four simulated supervisor checks. Each run is isolated, and containment leaves the incident unresolved.

For ASI08 and ASI10, **Inspect reference incident** runs an explicitly labelled fixed proposal with zero model calls. This lets you inspect the cascade or the scope violation even when the live model chooses a safe action.


## Automated checks and repository hygiene

GitHub Actions runs the deterministic pytest suite and JavaScript syntax checks
on pushes and pull requests. A failing check marks the workflow as failed.
To require passing checks before merging, enable a branch protection rule or
ruleset in the GitHub repository after its first push.

Local databases, the virtual environment, editor settings, logs and real environment
files are excluded by `.gitignore`. The example reports in `docs/examples` contain
synthetic observations. Screenshots show earlier lesson versions and may differ
from the current interface.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the development workflow and
[SECURITY.md](SECURITY.md) for reporting unintended security issues.

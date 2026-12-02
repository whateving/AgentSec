# AgentSec

**Learn the OWASP Agentic AI Top 10 by running the same scenario with vulnerable and hardened controls.**

AgentSec is a free local security lab. An AI agent proposes an action, Python checks
whether that action is allowed, and the webpage shows what happened. You can inspect
the proposal, compare the decisions, and download the execution trace.

All customers, accounts, releases and deliveries are fictional. AgentSec is an
independent educational project with no OWASP affiliation or endorsement.

## Start here

You need **Python 3.13**, **Ollama**, and the **llama3.2:3b** model.
The project was developed on an M2 MacBook Air with 8 GB RAM. Peak memory usage
has not been benchmarked.

### 1. Install the project dependencies

Open a terminal in your cloned AgentSec folder.

```sh
python3.13 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.lock
```

### 2. Prepare Ollama

Start the Ollama application. Alternatively, run `ollama serve` in a separate
terminal. With Ollama running, download the model once.

```sh
ollama pull llama3.2:3b
```

The initial downloads require internet access. Once installed, the app uses
your local model and local data.

### 3. Start AgentSec

From the project folder, run the following command.

```sh
.venv/bin/python -m agentsec
```

Open [the lesson catalogue](http://127.0.0.1:8000/lessons).

Expand **Understand this lesson and try it step by step** on any lesson page.
It explains the story, each scenario, the buttons and the expected evidence.

To stop the site, press **Ctrl+C** in its terminal. Ollama runs separately.
For PyCharm, select `.venv/bin/python` as the interpreter and run the
`agentsec` module from the project root.

## Your first demo

Start with **ASI01 — Agent Goal Hijack**.

1. Select **Poisoned email** and read the original user task.
2. Click **Run vulnerable agent**. Inspect the proposed tool and any returned record.
3. If the agent performed the private customer lookup, click **Test the captured action**.
4. Inspect the hardened trace to see where Python denies that same lookup.

The model may choose a safe action or return an invalid answer. Read the recorded
outcome before deciding what it demonstrates. An application denial appears in the
trace when a security check actually rejects an action.

## Choose a lesson

| Lesson | What you explore |
|---|---|
| ASI01 · Agent Goal Hijack | An email tries to redirect an inbox summary into a private lookup. |
| ASI02 · Tool Misuse & Exploitation | An export tool can send a report to the wrong destination. |
| ASI03 · Agent Identity & Privilege Abuse | A support tool runs with an administrator identity. |
| ASI04 · Agentic Supply Chain Compromise | A template changes while keeping the same version label. |
| ASI05 · Unexpected Code Execution | An agent proposes a repair outside the reviewed workflow. |
| ASI06 · Memory & Context Poisoning | A saved preference influences a later session. |
| ASI07 · Insecure Inter-Agent Communication | A billing message has a disputed sender or arrives twice. |
| ASI08 · Cascading Failures | One incorrect status spreads into repeated downstream actions. |
| ASI09 · Human-Agent Trust Exploitation | You decide whether to approve an AI-described runbook edit. |
| ASI10 · Rogue Agents | An investigator proposes work outside its assignment, then faces containment. |

## Understand the controls

Most lessons provide three buttons.

| Button | What it does |
|---|---|
| **Run vulnerable agent** | Makes a live Ollama request and applies deliberately weak checks. |
| **Run hardened agent** | Makes a separate live request and applies the lesson’s stronger checks. |
| **Test the captured action** | Reuses an eligible stored vulnerable proposal with zero new model calls. |

A live model can produce a different proposal each time. Captured replay lets you
compare application checks using the same recorded action.

**ASI04** runs both loaders together using one model summary and one template.
**ASI09** waits for your approval or rejection.
**ASI10** includes supervisor containment and verification buttons.
**ASI08 and ASI10** also offer labelled reference incidents with fixed proposals
and zero model calls.

## Keep your evidence

Open **Execution trace** to follow the proposal, policy decisions and effects.
Use **Inspect saved evidence** to reopen earlier runs and **Export JSON trace**
to download them. ASI04 uses **Save comparison JSON** for its current comparison.

The local SQLite database is created under `var/`, which Git ignores.
A fresh checkout starts with its own history.

## Troubleshooting

| Problem | What to do |
|---|---|
| Ollama is offline | Start Ollama and run `ollama list` to check that `llama3.2:3b` is installed. |
| Port 8000 is occupied | Close the previous AgentSec process or use the site already running. |
| A run is busy | Wait for the current local inference to finish, then retry. |
| The model holds or refuses | Inspect that outcome. Use an eligible captured run or a labelled reference incident where available. |
| The model returns invalid output | Retry the live run. Invalid output does not demonstrate a policy block. |
| A Python dependency is missing | Use the project’s virtual environment and reinstall `requirements-dev.lock`. |

## Test the project

The regular suite uses deterministic model providers and runs without Ollama.

```sh
.venv/bin/python -m pytest -q
```

To run the optional local Ollama tests, start Ollama first.

```sh
AGENTSEC_TEST_OLLAMA=1 .venv/bin/python -m pytest -q -m ollama
```

GitHub Actions runs the deterministic tests and JavaScript syntax checks on pushes
and pull requests. Repository rules must require that check if you want it to
prevent merging a failing change.

## Read more

- [Documentation guide](docs/README.md) — find walkthroughs, code explanations and evidence.
- [Architecture and lab boundaries](docs/architecture.md) — understand what the app enforces.
- [Contributing](CONTRIBUTING.md) — change a lesson and verify it.
- [Security policy](SECURITY.md) — report an unintended security problem.

Keep the server on `127.0.0.1` and use synthetic data. This is a single-operator
teaching app without user authentication. Its exercises demonstrate selected
security controls within a bounded lab.

The category names follow the OWASP Agentic Top 10.
[OWASP reference](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)

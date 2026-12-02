# Contributing

Start by following the [installation instructions](README.md#start-here).
Run commands from the project root so the app can find its fixtures and webpages.

## Make a change

1. Choose the lesson or behavior you want to improve.
2. Make a focused change with fictional inputs and bounded local effects.
3. Update the on-page guide if a scenario or button changes.
4. Add regression coverage when changing a security boundary.

The [code map](docs/architecture.md#find-the-important-code) points to each lesson’s
implementation. Keep the model proposal, application decision and actual effect
visible in the trace.

## Verify it

Run the deterministic suite.

```sh
.venv/bin/python -m pytest -q
```

For a frontend change, check the modified script with Node.js, then open the page.

```sh
node --check web/persistence.js
```

For a lesson change, exercise both profiles and captured replay where available.
A live run should report its actual outcome, including safe choices, invalid
responses and errors. Record a policy block only when a check rejects an action.

Optional Ollama tests are described in the [README](README.md#test-the-project).

## Submit it

Explain the problem, resulting behavior and checks you ran in the pull request.
Keep local databases, credentials, logs and virtual environments out of the change.
GitHub Actions runs deterministic tests and JavaScript syntax checks.

Report a vulnerability affecting real data or the host through the
[security reporting process](SECURITY.md).

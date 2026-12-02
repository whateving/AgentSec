# Contributing to AgentSec

Use Python 3.13 and the installation steps in the README. Run from the repository
root so the application can find its local fixtures and frontend assets.

Before submitting a change, run:

```sh
.venv/bin/python -m pytest -q
```

For a lesson change, exercise both profiles and the captured replay. Add a
regression test when changing a security boundary. CI uses scripted model
providers. Real Ollama tests are optional and require the locally installed model.

Keep examples synthetic. Preserve the local-only tool boundary and document the
specific checks a hardened profile enforces. A model refusing a request and an
application denying a proposed action are different outcomes in the UI.

Include the problem, the change and the verification results in a pull request.
Use a private report for an issue that could expose a user's machine or data.

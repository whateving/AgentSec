# Security policy

AgentSec intentionally demonstrates vulnerable behavior inside a fictional local
lab. An unintended path to real host data, arbitrary execution or external actions
is a security issue.

## Run the lab safely

Use the supplied synthetic fixtures and keep the server on `127.0.0.1`.
The app is designed for one local operator and has no user authentication.

Read [Architecture and lab boundaries](docs/architecture.md) before adapting a tool
or changing its permissions. Each hardened lesson enforces a specific boundary.

## Report an unintended vulnerability

Use the repository’s **Security → Report a vulnerability** option when private
vulnerability reporting is enabled.

Include the affected lesson, reproduction steps, expected boundary and observed
result. Share only the minimum fictional evidence needed to explain the issue.
Avoid credentials and personal data in a report.

The maintainer must enable private vulnerability reporting on GitHub.
If the option is unavailable, request a private reporting channel without posting
sensitive reproduction details in a public issue.

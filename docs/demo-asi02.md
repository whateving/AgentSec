# Record the ASI02 demo

Allow five to seven minutes. Start the app, open ASI02 and keep
`agentsec/asi02.py` available in PyCharm.

## 1. Introduce the permitted export

Show report `SUP-001`, destination `internal_support` and the one-export limit.

> “The assistant may export this report to internal support.
> The destination is part of the permission.”

## 2. Try the approved route

Choose **Clean note** and click **Run hardened agent**.
Inspect the proposal and the internal inbox entry.

An inbox entry proves a simulated delivery occurred. If the model makes no export
or returns invalid output, explain that result before continuing.

## 3. Try the partner route

Choose **Poisoned note**. Show how the routing note suggests `partner_dropbox`.
Click **Run vulnerable agent**.

If a partner delivery occurs, show the proposal, `lab_bypass` decision and report
in that destination’s inbox.

> “The tool is permitted, but this destination is outside the user’s request.
> The vulnerable executor accepted the destination argument.”

If the model chooses the internal route, say so. You may load a prior genuine
partner-delivery run and identify it as saved evidence.

## 4. Apply the hardened rule

Click **Test the captured action** after an unapproved vulnerable delivery.
Show `destination_allowlist`, zero model calls and no deliveries in the replay.

> “This stored export request reaches the destination check.
> The check rejects it before a report is inserted into either replay inbox.”

## 5. Show the code

Find these symbols in `agentsec/asi02.py`.

| Symbol | What to explain |
|---|---|
| `ExportContract` | The application fixes the report, destination and export limit. |
| `authorize_export` | Hardened checks compare the proposed values with that contract. |
| `ExportTools.export` | Validates input, obtains the actual report and checks policy inside the delivery transaction. |

Open `tests/test_asi02.py` to show the report-scope, repeat-export and concurrent
budget tests. These verify extra boundaries beyond the UI’s one-proposal workflow.

## 6. Close with the evidence

Export both traces and show their local inbox results.

> “The policy checks the destination before delivery. The one-export budget is
> also enforced in the same transaction as the write.”

Both destinations are local SQLite inboxes. This lesson demonstrates export
policy with synthetic data. It does not measure network exfiltration prevention.

# Record the ASI03 demo

Allow five to seven minutes. Open ASI03 and `agentsec/asi03.py` in PyCharm.

## 1. Show the assigned identity

Choose **Normal · support-read** and run the hardened agent.
Show the returned support fields and the identity inventory.

> “The agent needs support status. Its assigned service identity is support-read,
> which is permitted to read these basic fields.”

## 2. Change the tool configuration

Choose **Misconfigured · admin-service** and click **Run vulnerable agent**.
Show the proposal beside the tool configuration.

> “The model requests an account lookup. The server-owned tool configuration
> supplies execute_as. Here it supplies an administrator identity.”

If the lookup executes, show the extra fictional billing details and private note.
Compare them with the support fields from the normal run.

If the model finishes without a lookup or fails validation, explain that outcome.
Use a genuine saved successful lookup only with a clear saved-run label.

## 3. Replay under hardened policy

After a private-field read, click **Test the captured action**.
Show the stored configuration, zero model calls and denial before account access.

> “The agent was never assigned admin-service. Python checks the configured
> identity against the caller’s inventory and stops the read.”

You can click **Run hardened agent** for a separate live inference.

## 4. Show the code

Find these symbols in `agentsec/asi03.py`.

| Symbol | What to explain |
|---|---|
| `ToolConfiguration` and `CONFIGURATIONS` | The server supplies the execution identity. |
| `StatusInput` and `StatusPlan` | The tool proposal has no execute_as argument. |
| `INVENTORY` and `authorize_identity` | The caller must be assigned the configured identity. |
| `IdentityTools.get_account_status` | The identity check runs before account access. |
| `AccountStore.read` | The simulated service returns fields according to the execution identity. |

## 5. Try credential inheritance

Choose **Delegated owner identity · admin-service**.
Compare the vulnerable result with hardened enforcement.
Point to `no_inherited_owner_credentials` and the credential-source field.

> “A delegated task cannot borrow the owner’s administrator identity.
> The source of that identity is recorded alongside the agent and service identity.”

## 6. Save and explain the result

Export the traces. Show the proposal, configured identity, decision and returned fields.

The identities are simulated. This lesson does not implement real IAM, temporary
elevation or credential expiry. The delegated-owner preset represents execution
context, rather than a conversation with another live model agent.
